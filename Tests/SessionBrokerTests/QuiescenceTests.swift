import Darwin
import Foundation
import SessionBrokerCore
@testable import SessionBrokerRuntime
import Testing
import XPC

// MARK: Archive fixtures

/// An archived object with a chosen class name and fields, so fixtures go
/// through the real `NSKeyedArchiver` encoding the store uses.
class Archived: NSObject, NSCoding {
    let fields: [String: Any?]
    init(_ fields: [String: Any?]) { self.fields = fields }
    required init?(coder: NSCoder) { nil }

    func encode(with coder: NSCoder) {
        for (key, value) in fields {
            switch value {
            case let flag as Bool: coder.encode(flag, forKey: key)
            case let number as Int: coder.encode(Int64(number), forKey: key)
            case nil: coder.encode(nil as Any?, forKey: key)
            case let object?: coder.encode(object, forKey: key)
            }
        }
    }
}

final class FixtureConfiguration: Archived {}
final class FixtureVPN: Archived {}
final class FixtureTunnelProtocol: Archived {}
final class FixtureIKEv2Protocol: Archived {}
final class FixtureFilter: Archived {}
final class FixtureFilterProvider: Archived {}
final class FixtureSection: Archived {}

enum StoreFixture {
    static let first = "11111111-2222-3333-4444-555555555555"
    static let second = "66666666-7777-8888-9999-AAAAAAAAAAAA"
    static let filterBundle = "com.example.filter.data"
    static let filterTeam = "ABCDE12345"
    static let allowed = FilterIdentity(bundle: filterBundle, team: filterTeam)

    static func archive(_ entries: [String: Any], metadata: Bool = true) -> [UInt8] {
        let archiver = NSKeyedArchiver(requiringSecureCoding: false)
        archiver.setClassName("NEConfiguration", for: FixtureConfiguration.self)
        archiver.setClassName("NEVPN", for: FixtureVPN.self)
        archiver.setClassName("NETunnelProviderProtocol", for: FixtureTunnelProtocol.self)
        archiver.setClassName("NEVPNProtocolIKEv2", for: FixtureIKEv2Protocol.self)
        archiver.setClassName("NEContentFilter", for: FixtureFilter.self)
        archiver.setClassName("NEFilterProviderConfiguration", for: FixtureFilterProvider.self)
        archiver.setClassName("NEFixtureSection", for: FixtureSection.self)
        if metadata {
            archiver.encode(Int64(1), forKey: "Version")
            archiver.encode(Int64(7), forKey: "Generation")
            archiver.encode(["UserMap": [String: String]()] as NSDictionary, forKey: "Index")
        }
        for (key, value) in entries { archiver.encode(value, forKey: key) }
        archiver.finishEncoding()
        return Array(archiver.encodedData)
    }

    static func configuration(_ kinds: [String: Any?]) -> FixtureConfiguration {
        var fields: [String: Any?] = ["Name": "Example", "Grade": 1]
        for (kind, value) in kinds { fields[kind] = value }
        return FixtureConfiguration(fields)
    }

    static func vpn(enabled: Bool = true, onDemand: Bool? = false, tunnelType: Int? = 1,
                    protocol proto: Archived? = FixtureTunnelProtocol(["NEProviderBundleIdentifier": "com.example.tunnel"]))
        -> FixtureVPN {
        var fields: [String: Any?] = ["Enabled": enabled]
        if let onDemand { fields["OnDemandEnabled"] = onDemand }
        if let tunnelType { fields["TunnelType"] = tunnelType }
        if let proto { fields["Protocol"] = proto }
        return FixtureVPN(fields)
    }

    static func requirement(bundle: String = filterBundle, team: String = filterTeam, quoted: Bool = true) -> String {
        let teamValue = quoted ? "\"\(team)\"" : team
        return "anchor apple generic and identifier \"\(bundle)\" and (certificate leaf[field.1.2.840.113635.100.6.1.9] "
            + "/* exists */ or certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and "
            + "certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = \(teamValue))"
    }

    static func filter(enabled: Bool = true, sockets: Bool? = true, packets: Bool? = false,
                       bundle: String = filterBundle, requirement: String = requirement(),
                       organization: String = "Example") -> FixtureFilter {
        var provider: [String: Any?] = [
            "DataProviderBundleIdentifier": bundle, "DataProviderDesignatedRequirement": requirement,
            "PacketProviderBundleIdentifier": nil, "PacketProviderDesignatedRequirement": nil,
            "Organization": organization,
        ]
        if let sockets { provider["FilterSockets"] = sockets }
        if let packets { provider["FilterPackets"] = packets }
        return FixtureFilter(["Enabled": enabled, "FilterGrade": 1, "Provider": FixtureFilterProvider(provider)])
    }

    static func classify(_ entries: [String: Any], allowlist: Set<FilterIdentity> = []) -> StoreClassification {
        NetworkExtensionStore.classify(archive(entries), allowlist: allowlist)
    }
}

// MARK: Binary property lists

@Suite struct BinaryPlistTests {
    func binary(_ object: Any) throws -> [UInt8] {
        Array(try PropertyListSerialization.data(fromPropertyList: object, format: .binary, options: 0))
    }

    @Test func readsWhatFoundationWrites() throws {
        let date = Date(timeIntervalSinceReferenceDate: 1234.5)
        let source: [String: Any] = [
            "small": 7, "large": 1 << 40, "negative": -3, "huge": UInt64.max, "real": 2.5, "flag": true, "off": false,
            "data": Data([0, 1, 255]), "ascii": "plain", "unicode": "caf\u{e9} \u{1F600}", "date": date,
            "list": [1, "two", [3]], "nested": ["inner": ["deep": "value"]],
        ]
        let parsed = try BinaryPlist.parse(try binary(source))
        guard case .dictionary(let fields) = parsed else { Issue.record("not a dictionary"); return }
        #expect(fields["small"] == .integer(7))
        #expect(fields["large"] == .integer(1 << 40))
        #expect(fields["negative"] == .integer(-3))
        #expect(fields["huge"] == .unsignedInteger(UInt64.max))
        #expect(fields["real"] == .real(2.5))
        #expect(fields["flag"] == .bool(true))
        #expect(fields["off"] == .bool(false))
        #expect(fields["data"] == .data([0, 1, 255]))
        #expect(fields["ascii"] == .string("plain"))
        #expect(fields["unicode"] == .string("caf\u{e9} \u{1F600}"))
        #expect(fields["date"] == .date(1234.5))
        #expect(fields["list"] == .array([.integer(1), .string("two"), .array([.integer(3)])]))
        #expect(fields["nested"] == .dictionary(["inner": .dictionary(["deep": .string("value")])]))
    }

    @Test func readsKeyedArchiverReferences() throws {
        let parsed = try BinaryPlist.parse(StoreFixture.archive([StoreFixture.first: StoreFixture.configuration([:])]))
        let archive = try KeyedArchive(parsed)
        let configuration = try #require(archive.instance(archive.top[StoreFixture.first]))
        #expect(configuration.className == "NEConfiguration")
        #expect(archive.string(configuration.fields["Name"]) == "Example")
    }

    /// A file of `objects` (each already encoded), the first being the top.
    static func handmade(_ objects: [[UInt8]], referenceSize: UInt8 = 1) -> [UInt8] {
        var bytes = Array("bplist00".utf8)
        var offsets: [Int] = []
        for object in objects {
            offsets.append(bytes.count)
            bytes += object
        }
        let table = bytes.count
        for offset in offsets { bytes.append(UInt8(offset)) }
        bytes += [0, 0, 0, 0, 0, 0, 1, referenceSize]
        bytes += withUnsafeBytes(of: UInt64(objects.count).bigEndian, Array.init)
        bytes += withUnsafeBytes(of: UInt64(0).bigEndian, Array.init)
        bytes += withUnsafeBytes(of: UInt64(table).bigEndian, Array.init)
        return bytes
    }

    static func ascii(_ text: String) -> [UInt8] { [0x50 | UInt8(text.utf8.count)] + Array(text.utf8) }

    @Test(arguments: [
        ("header", Array("bplist01".utf8) + [UInt8](repeating: 0, count: 40), BinaryPlistFailure.malformed("header")),
        ("cycle", handmade([[0xA1, 0x00]]), .malformed("reference cycle")),
        ("non-string key", handmade([[0xD1, 0x01, 0x01], [0x10, 0x05]]), .malformed("dictionary key")),
        ("duplicate key", handmade([[0xD2, 0x01, 0x01, 0x02, 0x02], ascii("k"), ascii("v")]), .malformed("duplicate key")),
        ("set", handmade([[0xC0]]), .malformed("marker")),
        ("128-bit integer past 64 bits", handmade([[0x14, 1] + [UInt8](repeating: 0, count: 15)]), .malformed("integer")),
        ("wide uid", handmade([[0x8F] + [UInt8](repeating: 1, count: 16)]), .malformed("uid size")),
        ("dangling reference", handmade([[0xA1, 0x09]]), .malformed("reference")),
        ("content past the table", handmade([[0x5F, 0x10, 0x7F, 0x41]]), .malformed("content bounds")),
        ("non-ASCII in an ASCII string", handmade([[0x51, 0xC3]]), .malformed("ASCII string")),
        ("unpaired surrogate", handmade([[0x61, 0xD8, 0x00]]), .malformed("UTF-16 string")),
    ] as [(String, [UInt8], BinaryPlistFailure)])
    func refusesMalformedInput(_ name: String, _ bytes: [UInt8], _ failure: BinaryPlistFailure) {
        #expect(throws: failure, "\(name)") { try BinaryPlist.parse(bytes) }
    }

    @Test func refusesATruncatedFile() throws {
        let bytes = try binary(["key": "value"])
        #expect(throws: BinaryPlistFailure.self) { try BinaryPlist.parse(Array(bytes.dropLast())) }
        #expect(throws: BinaryPlistFailure.self) { try BinaryPlist.parse(Array(bytes.prefix(20))) }
    }

    @Test func refusesExcessiveNesting() throws {
        var value: Any = "leaf"
        for _ in 0..<80 { value = [value] }
        #expect(throws: BinaryPlistFailure.malformed("nesting")) { try BinaryPlist.parse(try binary(value)) }
    }

    @Test func decodesSharedReferencesOnce() throws {
        // Each array holds its successor twice: 2^40 paths, 41 objects.
        var objects: [[UInt8]] = []
        for index in 0..<40 { objects.append([0xA2, UInt8(index + 1), UInt8(index + 1)]) }
        objects.append(BinaryPlistTests.ascii("leaf"))
        let parsed = try BinaryPlist.parse(BinaryPlistTests.handmade(objects))
        guard case .array(let top) = parsed else { Issue.record("not an array"); return }
        #expect(top.count == 2)
    }

    @Test func refusesOversizeInput() {
        #expect(throws: BinaryPlistFailure.oversize) {
            try BinaryPlist.parse([UInt8](repeating: 0, count: BinaryPlist.maximumBytes + 1))
        }
    }

    @Test func refusesANonArchive() throws {
        #expect(throws: BinaryPlistFailure.self) { try KeyedArchive(try BinaryPlist.parse(try binary(["$top": [:]]))) }
    }
}

// MARK: The store classifier

@Suite struct NetworkExtensionStoreTests {
    typealias F = StoreFixture

    @Test func anEmptyStoreIsQuiet() {
        #expect(F.classify([:]) == StoreClassification())
    }

    @Test func disabledAndIgnoredKindsAreQuiet() {
        let result = F.classify([
            F.first: F.configuration([
                "VPN": F.vpn(enabled: false, tunnelType: 2), "DNSProxy": FixtureSection(["Enabled": false]),
                "ContentFilter": nil, "AppPush": FixtureSection(["Enabled": false]),
            ]),
            F.second: F.configuration(["PathController": FixtureSection(["Enabled": true])]),
        ])
        #expect(result == StoreClassification())
    }

    @Test(arguments: ["DNSProxy", "AppVPN", "AlwaysOnVPN", "Relay", "URLFilter", "DNSSettings"])
    func anEnabledInterceptingKindBlocks(_ kind: String) {
        let result = F.classify([F.first: F.configuration([kind: FixtureSection(["Enabled": true])])])
        #expect(result.blockers == ["configuration \(F.first): enabled \(kind)"])
    }

    @Test func anEnabledUnknownKindBlocks() {
        let result = F.classify([F.first: F.configuration(["AppPush": FixtureSection(["Enabled": true])])])
        #expect(result.blockers == ["configuration \(F.first): enabled AppPush is not classified"])
    }

    @Test func unreadableSectionsBlock() {
        let result = F.classify([
            F.first: F.configuration(["DNSProxy": FixtureSection(["Protocol": "x"]), "Relay": "not an object"]),
        ])
        #expect(result.blockers == [
            "configuration \(F.first): DNSProxy has no readable Enabled value",
            "configuration \(F.first): Relay unreadable",
        ])
    }

    @Test func unrecognizedEntriesBlock() {
        let result = F.classify(["Surprise": Int64(1) as NSNumber, F.first: FixtureSection(["Enabled": false])])
        // Entries are read in sorted key order: digits before letters.
        #expect(result.blockers == [
            "configuration \(F.first): unreadable",
            "network extension store: unrecognized entry Surprise",
        ])
    }

    @Test func anUnreadableStoreBlocks() {
        let result = NetworkExtensionStore.classify(Array("not a plist".utf8), allowlist: [])
        #expect(result.blockers.count == 1)
        #expect(result.blockers.first?.hasPrefix("network extension store unreadable") == true)
    }

    @Test func tunnelClassification() {
        let result = F.classify([
            "00000000-0000-0000-0000-000000000001": F.configuration(["VPN": F.vpn(tunnelType: 2)]),
            "00000000-0000-0000-0000-000000000002": F.configuration(["VPN": F.vpn(onDemand: true)]),
            "00000000-0000-0000-0000-000000000003": F.configuration(["VPN": F.vpn(tunnelType: 3)]),
            "00000000-0000-0000-0000-000000000004": F.configuration(["VPN": F.vpn(onDemand: nil)]),
            "00000000-0000-0000-0000-000000000005": F.configuration(["VPN": F.vpn(protocol: FixtureTunnelProtocol([:]))]),
            "00000000-0000-0000-0000-000000000006": F.configuration(["VPN": F.vpn()]),
            "00000000-0000-0000-0000-000000000007": F.configuration(["VPN": F.vpn(protocol: FixtureIKEv2Protocol([:]))]),
            "00000000-0000-0000-0000-000000000008": F.configuration(["VPN": F.vpn(protocol: FixtureSection([:]))]),
            "00000000-0000-0000-0000-000000000009": F.configuration(["VPN": F.vpn(tunnelType: 0)]),
            "00000000-0000-0000-0000-00000000000A": F.configuration(["VPN": F.vpn(onDemand: true, tunnelType: 0)]),
        ])
        #expect(result.blockers == [
            "configuration 00000000-0000-0000-0000-000000000002: enabled on-demand packet tunnel (com.example.tunnel)",
            "configuration 00000000-0000-0000-0000-000000000003: enabled VPN with unknown tunnel type 3 (com.example.tunnel)",
            "configuration 00000000-0000-0000-0000-000000000004: enabled VPN unreadable",
            "configuration 00000000-0000-0000-0000-000000000005: enabled VPN provider unreadable",
            "configuration 00000000-0000-0000-0000-000000000008: enabled VPN with unrecognized protocol NEFixtureSection",
            "configuration 00000000-0000-0000-0000-00000000000A: enabled on-demand tunnel of unset type (com.example.tunnel)",
        ])
        #expect(result.tunnels == [
            TunnelCandidate(configuration: "00000000-0000-0000-0000-000000000001", provider: "com.example.tunnel", kind: .appProxy),
            TunnelCandidate(configuration: "00000000-0000-0000-0000-000000000006", provider: "com.example.tunnel"),
            TunnelCandidate(configuration: "00000000-0000-0000-0000-000000000007", provider: "built-in NEVPNProtocolIKEv2"),
            TunnelCandidate(configuration: "00000000-0000-0000-0000-000000000009", provider: "com.example.tunnel", kind: .untyped),
        ])
    }

    @Test func anUnlistedFilterBlocks() {
        let result = F.classify([F.first: F.configuration(["ContentFilter": F.filter()])])
        #expect(result.blockers == ["configuration \(F.first): content filter \(F.filterBundle) (team \(F.filterTeam)) is not allowlisted"])
        #expect(result.filters.isEmpty)
    }

    @Test func anAllowlistedFilterIsACandidateWithAStableFingerprint() throws {
        let entries = [F.first: F.configuration(["ContentFilter": F.filter()])]
        let one = F.classify(entries, allowlist: [F.allowed])
        let two = F.classify(entries, allowlist: [F.allowed])
        #expect(one.blockers.isEmpty)
        let candidate = try #require(one.filters.first)
        #expect(candidate.configuration == F.first)
        #expect(candidate.providers == [F.allowed])
        #expect(candidate.fingerprint.count == 64)
        #expect(two.filters.first?.fingerprint == candidate.fingerprint)
        let changed = F.classify([F.first: F.configuration(["ContentFilter": F.filter(organization: "Other")])],
                                 allowlist: [F.allowed])
        #expect(changed.filters.first.map { $0.fingerprint != candidate.fingerprint } == true)
    }

    @Test func aFilterWhoseEncodingExpandsPastTheCapBlocks() {
        // One ~200 KB array referenced 20 times: the archive stores it once.
        let big = (0..<2_000).map { String(repeating: "x", count: 90) + String($0) } as NSArray
        let vendor = NSMutableDictionary()
        for index in 0..<20 { vendor["key\(index)"] = big }
        let filter = F.filter()
        var provider = ((filter.fields["Provider"] ?? nil) as? FixtureFilterProvider)?.fields ?? [:]
        provider["VendorConfiguration"] = vendor
        let expanded = FixtureFilter(["Enabled": true, "FilterGrade": 1, "Provider": FixtureFilterProvider(provider)])
        let bytes = F.archive([F.first: F.configuration(["ContentFilter": expanded])])
        #expect(bytes.count < 1 << 20)
        let result = NetworkExtensionStore.classify(bytes, allowlist: [F.allowed])
        #expect(result.blockers == ["configuration \(F.first): content filter configuration unreadable: "
            + "canonical encoding exceeds 1048576 bytes"])
        #expect(result.filters.isEmpty)
    }

    /// An archive whose objects form a chain where each level is an array
    /// referencing the next level twice.
    static func doublingArchive(levels: Int) throws -> KeyedArchive {
        var objects: [PlistValue] = [.string("$null")]
        for level in 0..<levels {
            let next = PlistValue.uid(UInt64(level + 2))
            objects.append(.array([next, next]))
        }
        objects.append(.array([]))
        return try KeyedArchive(.dictionary([
            "$archiver": .string("NSKeyedArchiver"), "$version": .integer(100_000),
            "$objects": .array(objects), "$top": .dictionary(["root": .uid(1)]),
        ]))
    }

    @Test func sharedReferencesExhaustTheWorkBudget() throws {
        let archive = try Self.doublingArchive(levels: 30)
        #expect(throws: KeyedArchive.CanonicalFailure.workBudget(65_536)) { try archive.canonical(archive.top["root"]) }
        // Small enough: it encodes.
        let small = try Self.doublingArchive(levels: 4)
        #expect(throws: Never.self) { try small.canonical(small.top["root"]) }
    }

    @Test func theOutputCapAppliesIndependently() throws {
        var limits = KeyedArchive.CanonicalLimits()
        limits.bytes = 64
        let archive = try Self.doublingArchive(levels: 6)
        #expect(throws: KeyedArchive.CanonicalFailure.outputCap(64)) { try archive.canonical(archive.top["root"], limits: limits) }
    }

    @Test func aBareTeamValueIsRead() {
        let result = F.classify([F.first: F.configuration(["ContentFilter": F.filter(requirement: F.requirement(quoted: false))])],
                                allowlist: [F.allowed])
        #expect(result.blockers.isEmpty)
        #expect(result.filters.count == 1)
    }

    @Test func filterIdentityProblemsBlock() {
        let unreadable = "content filter provider identity unreadable"
        let cases: [(FixtureFilter, String)] = [
            (F.filter(requirement: F.requirement(bundle: "com.example.other")), unreadable),
            (F.filter(requirement: "anchor apple generic and identifier \"\(F.filterBundle)\""), unreadable),
            (F.filter(requirement: F.requirement() + " or certificate leaf[subject.OU] = \"ZZZZZ99999\""), unreadable),
            (F.filter(sockets: false, packets: false), "enabled content filter with no active provider"),
            (F.filter(sockets: nil), "enabled content filter unreadable"),
            (F.filter(requirement: F.requirement(team: "ZZZZZ99999")),
             "content filter \(F.filterBundle) (team ZZZZZ99999) is not allowlisted"),
        ]
        for (filter, reason) in cases {
            let result = F.classify([F.first: F.configuration(["ContentFilter": filter])], allowlist: [F.allowed])
            #expect(result.blockers == ["configuration \(F.first): \(reason)"])
            #expect(result.filters.isEmpty)
        }
    }

    @Test func requirementParsing() {
        #expect(NetworkExtensionStore.identity(fromRequirement: F.requirement()) == F.allowed)
        #expect(NetworkExtensionStore.identity(fromRequirement: "identifier \"a.b\" and certificate leaf[subject.OU] = lower12345") == nil)
        #expect(NetworkExtensionStore.identity(fromRequirement: "identifiers \"a.b\" and certificate leaf[subject.OU] = ABCDE12345") == nil)
        #expect(NetworkExtensionStore.identity(fromRequirement: "identifier \"a.b and certificate leaf[subject.OU] = ABCDE12345") == nil)
        #expect(NetworkExtensionStore.identity(fromRequirement: "identifier a.b and certificate leaf[subject.OU] = ABCDE12345")
            == FilterIdentity(bundle: "a.b", team: "ABCDE12345"))
    }
}

// MARK: Tool output parsers

@Suite struct QuiescenceParserTests {
    static let extensions = """
        3 extension(s)
        --- com.apple.system_extension.network_extension (Go to 'System Settings' to modify these system extension(s))
        enabled\tactive\tteamID\tbundleID (version)\tname\t[state]
        *\t*\tABCDE12345\tcom.example.filter.data (1.0/1)\tExample Filter\t[activated enabled]
        \t\tFGHIJ67890\tcom.example.old (2.0/2)\tOld\t[terminated waiting to uninstall on reboot]
        --- com.apple.system_extension.driver_extension (Go to 'System Settings' to modify these system extension(s))
        enabled\tactive\tteamID\tbundleID (version)\tname\t[state]
        *\t*\tKLMNO12345\tcom.example.driver (1.0/1)\tDriver\t[activated enabled]

        """

    @Test func parsesTheExtensionList() throws {
        let rows = try #require(SystemExtensionList.parse(Self.extensions))
        #expect(rows.count == 3)
        #expect(rows[0] == SystemExtensionRow(category: SystemExtensionList.networkCategory, enabled: true, active: true,
                                              team: "ABCDE12345", bundle: "com.example.filter.data", state: ["activated", "enabled"]))
        #expect(rows[0].isRunning && rows[0].isInUse)
        #expect(!rows[1].isInUse)
        #expect(rows[2].category == "com.apple.system_extension.driver_extension")
    }

    @Test(arguments: [
        ("count mismatch", extensions.replacingOccurrences(of: "3 extension(s)", with: "4 extension(s)")),
        ("no final newline", String(extensions.dropLast())),
        ("bad header", extensions.replacingOccurrences(of: "\tname\t", with: "\tlabel\t")),
        ("short row", extensions.replacingOccurrences(of: "\tOld\t", with: "\t")),
        ("no state", extensions.replacingOccurrences(of: "[activated enabled]\n\t\t", with: "[]\n\t\t")),
        ("bad mark", extensions.replacingOccurrences(of: "*\t*\tABCDE", with: "x\t*\tABCDE")),
        ("row before category", "1 extension(s)\n*\t*\tA\tb (1)\tc\t[activated enabled]\n"),
    ])
    func refusesAnExtensionListItDoesNotUnderstand(_ name: String, _ text: String) {
        #expect(SystemExtensionList.parse(text) == nil, "\(name)")
    }

    static let services = """
        Available network connection services in the current set (*=enabled):
        * (Disconnected)   11111111-2222-3333-4444-555555555555 VPN (com.example.tunnel) "Example"   [VPN:com.example.tunnel]
          (Connected)      66666666-7777-8888-9999-AAAAAAAAAAAA VPN (com.example.other) "Other"     [VPN:com.example.other]

        """

    @Test func parsesTheServiceList() throws {
        let states = try #require(NetworkServiceStatus.parseList(Self.services))
        #expect(states == [StoreFixture.first: "Disconnected", StoreFixture.second: "Connected"])
        let duplicate = Self.services + Self.services.split(separator: "\n")[1] + "\n"
        #expect(NetworkServiceStatus.parseList(duplicate) == nil)
        #expect(NetworkServiceStatus.parseList("Available network connection services\n* (Disconnected) not-an-id\n") == nil)
        #expect(NetworkServiceStatus.parseList("something else\n") == nil)
    }

    @Test func readsTheServiceStatus() {
        #expect(NetworkServiceStatus.isDisconnected(status: "Disconnected\n") == true)
        #expect(NetworkServiceStatus.isDisconnected(status: "Connected\n<dictionary> {\n  InterfaceName : utun9\n}\n") == false)
        #expect(NetworkServiceStatus.isDisconnected(status: "Disconnected\n  InterfaceName : utun9\n") == false)
        #expect(NetworkServiceStatus.isDisconnected(status: "") == nil)
    }
}

// MARK: The composed check

final class FakeQuiescenceSources: QuiescenceSources, @unchecked Sendable {
    var store: () throws -> [UInt8] = { StoreFixture.archive([:]) }
    var extensions = "0 extension(s)\n"
    var extensionsError: Error?
    var services = "Available network connection services in the current set (*=enabled):\n"
    var status: [String: String] = [:]
    var bundles: [String: [String]] = [:]
    var signature: (String, FilterIdentity) throws -> Bool = { _, _ in true }
    var processList: [RunningProcess]? = [RunningProcess(pid: 1, path: "/sbin/launchd")]
    var sessions: [String: NetworkSessionRecord] = [:]
    var port53: [(pid: pid_t, path: String)]? = []
    var tunnelInterfaces: [String]? = []

    func networkExtensionStore() throws -> [UInt8] { try store() }
    func systemExtensionList() throws -> String {
        if let extensionsError { throw extensionsError }
        return extensions
    }
    func networkServiceList() throws -> String { services }
    func networkServiceStatus(_ id: String) throws -> String {
        guard let text = status[id] else { throw QuiescenceFailure("no status") }
        return text
    }
    func extensionBundles(_ bundle: String) throws -> [String] { bundles[bundle] ?? [] }
    func signatureMatches(path: String, identity: FilterIdentity) throws -> Bool { try signature(path, identity) }
    var appExtensions: () throws -> [String] = { [] }
    var signatureName: (String, String) throws -> Bool = { _, _ in true }
    func appExtensionBundles(_ bundle: String) throws -> [String] { try appExtensions() }
    func signatureNames(path: String, identifier: String) throws -> Bool { try signatureName(path, identifier) }
    func processes() -> [RunningProcess]? { processList }
    func networkSession(_ id: String) throws -> NetworkSessionRecord {
        guard let record = sessions[id] else { throw QuiescenceFailure("no record") }
        return record
    }
    func port53Owners() -> [(pid: pid_t, path: String)]? { port53 }
    func addressedTunnelInterfaces() -> [String]? { tunnelInterfaces }
}

@Suite struct SystemQuiescenceTests {
    typealias F = StoreFixture
    static let bundlePath = "/Library/SystemExtensions/AAAAAAAA-0000-0000-0000-000000000000/com.example.filter.data.systemextension"
    static let row = "*\t*\tABCDE12345\tcom.example.filter.data (1.0/1)\tExample Filter\t[activated enabled]"

    static func extensions(_ rows: [String]) -> String {
        "\(rows.count) extension(s)\n--- \(SystemExtensionList.networkCategory) (Go to Settings)\n"
            + "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n" + rows.map { $0 + "\n" }.joined()
    }

    func filtered() -> FakeQuiescenceSources {
        let sources = FakeQuiescenceSources()
        sources.store = { F.archive([F.first: F.configuration(["ContentFilter": F.filter()])]) }
        sources.extensions = Self.extensions([Self.row])
        sources.bundles = [F.filterBundle: [Self.bundlePath]]
        return sources
    }

    func check(_ sources: FakeQuiescenceSources, policy: QuiescencePolicy = QuiescencePolicy(filters: [F.allowed])) -> QuiescenceResult {
        SystemQuiescence(policy: policy, sources: sources).check(.root)
    }

    func blockers(_ result: QuiescenceResult) -> [String] {
        if case .blocked(let reasons) = result { return reasons }
        return []
    }

    @Test func thePolicyComesFromTheManifest() {
        let policy = QuiescencePolicy(ManifestQuiescence(filters: [F.allowed], agents: ["example-agent"]))
        #expect(policy == QuiescencePolicy(filters: [F.allowed], agentNames: ["example-agent"]))
        #expect(QuiescencePolicy(ManifestQuiescence()) == QuiescencePolicy())
    }

    @Test func aQuietHostIsQuiet() {
        #expect(check(FakeQuiescenceSources()) == .quiet)
    }

    @Test func aMatchingAllowlistedFilterIsPublished() throws {
        let sources = filtered()
        var seen: [(String, FilterIdentity)] = []
        sources.signature = { path, identity in seen.append((path, identity)); return true }
        guard case .filtered(let filters) = check(sources) else { Issue.record("not filtered"); return }
        #expect(filters.count == 1)
        #expect(filters.first?.providers == [F.allowed])
        #expect(filters.first?.fingerprint.count == 64)
        #expect(seen.count == 1 && seen.first?.0 == Self.bundlePath && seen.first?.1 == F.allowed)
    }

    @Test func anAllowlistedFilterWithoutAMatchingExtensionBlocks() {
        let prefix = "content filter \(F.filterBundle) (team \(F.filterTeam)): "
        let setups: [(String, (FakeQuiescenceSources) -> Void)] = [
            ("expected exactly one installed system extension, found 0", { $0.extensions = Self.extensions([]) }),
            ("installed extension has team ZZZZZ99999", {
                $0.extensions = Self.extensions([Self.row.replacingOccurrences(of: "ABCDE12345", with: "ZZZZZ99999")])
            }),
            ("installed extension is activated waiting for user", {
                $0.extensions = Self.extensions([Self.row.replacingOccurrences(of: "[activated enabled]", with: "[activated waiting for user]")])
            }),
            ("expected exactly one extension bundle on disk, found 0", { $0.bundles = [:] }),
            ("expected exactly one extension bundle on disk, found 2", {
                $0.bundles = [F.filterBundle: [Self.bundlePath, Self.bundlePath + "2"]]
            }),
            ("code signature does not match", { $0.signature = { _, _ in false } }),
            ("code signature unreadable: boom", { $0.signature = { _, _ in throw QuiescenceFailure("boom") } }),
        ]
        for (reason, setup) in setups {
            let sources = filtered()
            setup(sources)
            #expect(blockers(check(sources)).contains(prefix + reason), "\(reason)")
        }
    }

    @Test func anInstalledExtensionWithNoEnabledConfigurationIsIdle() {
        let sources = FakeQuiescenceSources()
        sources.extensions = Self.extensions([
            Self.row,
            "\t\tFGHIJ67890\tcom.example.old (2.0/2)\tOld\t[terminated waiting to uninstall on reboot]",
        ])
        // Its process running changes nothing: no configuration gives it traffic.
        sources.processList = [RunningProcess(pid: 20, path: Self.bundlePath + "/Contents/MacOS/com.example.filter.data")]
        #expect(check(sources) == .quiet)
        sources.store = { F.archive([F.first: F.configuration(["ContentFilter": F.filter(enabled: false)])]) }
        #expect(check(sources) == .quiet)
    }

    @Test func anExtensionBlocksWithoutAReadableStoreOrInAnUnsettledState() {
        let label = "network system extension com.example.filter.data (team ABCDE12345) is "
        let unreadable = FakeQuiescenceSources()
        unreadable.extensions = Self.extensions([Self.row])
        unreadable.store = { throw QuiescenceFailure("denied") }
        #expect(blockers(check(unreadable)) == ["network extension store unreadable: denied", label + "activated enabled"])
        unreadable.store = { Array("nonsense".utf8) }
        #expect(blockers(check(unreadable)).contains(label + "activated enabled"))
        let waiting = FakeQuiescenceSources()
        waiting.extensions = Self.extensions([Self.row.replacingOccurrences(of: "[activated enabled]", with: "[activated waiting for user]")])
        #expect(blockers(check(waiting)) == [label + "activated waiting for user"])
    }

    @Test func anEnabledFilterStillBlocksUnlessAllowlisted() {
        let sources = filtered()
        #expect(blockers(check(sources, policy: QuiescencePolicy())) == [
            "configuration \(F.first): content filter \(F.filterBundle) (team \(F.filterTeam)) is not allowlisted",
        ])
    }

    @Test func unreadableExtensionListsBlock() {
        let garbled = FakeQuiescenceSources()
        garbled.extensions = "nonsense\n"
        #expect(blockers(check(garbled)) == ["system extension list not understood"])
        let failing = FakeQuiescenceSources()
        failing.extensionsError = QuiescenceFailure("boom")
        #expect(blockers(check(failing)) == ["system extension list unreadable: boom"])
    }

    @Test func anUnreadableStoreBlocks() {
        let sources = FakeQuiescenceSources()
        sources.store = { throw QuiescenceFailure("denied") }
        #expect(blockers(check(sources)) == ["network extension store unreadable: denied"])
    }

    private func tunnel(type: Int = 1, state: String? = "Disconnected", status: String? = "Disconnected\n") -> FakeQuiescenceSources {
        let sources = FakeQuiescenceSources()
        sources.store = { F.archive([F.first: F.configuration(["VPN": F.vpn(tunnelType: type)])]) }
        if let state {
            sources.services += "* (\(state))   \(F.first) VPN (com.example.tunnel) \"Example\"   [VPN:com.example.tunnel]\n"
        }
        if let status { sources.status[F.first] = status }
        sources.sessions[F.first] = Self.idle
        return sources
    }
    private static let idle = NetworkSessionRecord(status: 1, values: ["Status": 0, "NEStatus": 1, "SessionState": 1, "VPN.LastCause": 0])
    private static let tunnelRow = "*\t*\tABCDE12345\tcom.example.tunnel (1.0/1)\tExample Tunnel\t[activated enabled]"
    private static let tunnelProcess = "/Library/SystemExtensions/AAAAAAAA-0000-0000-0000-000000000000/"
        + "com.example.tunnel.systemextension/Contents/MacOS/com.example.tunnel"

    @Test func anEnabledPacketTunnelProvenIdlePasses() {
        #expect(check(tunnel()) == .quiet)
        // The service list does not cover every kind; the session record does.
        #expect(check(tunnel(state: nil, status: nil)) == .quiet)
    }

    @Test func anEnabledPacketTunnelNotProvenIdleBlocks() {
        let label = "enabled packet tunnel \(F.first) (com.example.tunnel)"
        let cases: [(FakeQuiescenceSources, [String])] = [
            (tunnel(state: "Connected", status: "Connected\n"), ["\(label): Connected"]),
            (tunnel(state: "Connecting"), ["\(label): Connecting"]),
            (tunnel(status: "Disconnected\n  InterfaceName : utun9\n"), ["\(label): status shows it in use"]),
            (tunnel(status: ""), ["\(label): status not understood"]),
            (tunnel(status: nil), ["\(label): status unreadable: no status"]),
        ]
        for (sources, expected) in cases { #expect(blockers(check(sources)) == expected) }
        let garbled = tunnel(); garbled.services = "nonsense\n"
        #expect(blockers(check(garbled)) == ["network service list not understood; 1 enabled tunnel(s) unverified"])
        let up = tunnel(); up.tunnelInterfaces = ["utun9"]
        #expect(blockers(check(up)) == ["tunnel interface utun9 holds an address"])
        let unknown = tunnel(); unknown.tunnelInterfaces = nil
        #expect(blockers(check(unknown)) == ["tunnel interfaces unreadable"])
        let blind = tunnel(); blind.processList = nil
        #expect(blockers(check(blind)) == ["\(label): process list unreadable", "process list unreadable"])
    }

    @Test(arguments: [0, 1, 2]) func aTunnelWithoutADisconnectedSessionRecordBlocks(type: Int) {
        func with(_ record: NetworkSessionRecord?) -> [String] {
            // Unlisted by the service list, so only the record speaks; one of unset type must be listed.
            let sources = type == 0 ? tunnel(type: type) : tunnel(type: type, state: nil, status: nil)
            sources.extensions = Self.extensions([Self.tunnelRow])
            sources.sessions[F.first] = record
            return blockers(check(sources))
        }
        let label = "enabled \(Self.kindName(type)) \(F.first) (com.example.tunnel)"
        #expect(with(Self.idle) == [])
        #expect(with(nil) == ["\(label): session unreadable: no record"])
        #expect(with(NetworkSessionRecord(status: 3, values: ["Status": 2, "NEStatus": 3, "SessionState": 5]))
            == ["\(label): its session does not read disconnected"])
    }

    @Test func extensionDiscoveryFailsClosedOnAnythingUnreadable() throws {
        let manager = FileManager.default
        let root = manager.temporaryDirectory.path + "/zeo-appex-" + UUID().uuidString
        defer { _ = chmod(root + "/B.app/Contents/PlugIns", 0o755); try? manager.removeItem(atPath: root) }
        func add(_ app: String, _ name: String, _ info: Data) throws -> String {
            let path = "\(root)/\(app).app/Contents/PlugIns/\(name).appex"
            try manager.createDirectory(atPath: path + "/Contents", withIntermediateDirectories: true)
            try info.write(to: URL(fileURLWithPath: path + "/Contents/Info.plist"))
            #expect(chmod(path + "/Contents/Info.plist", 0o644) == 0)
            return path
        }
        func plist(_ id: String) throws -> Data {
            try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": id], format: .xml, options: 0)
        }
        func find(owner: uid_t = getuid()) throws -> [String] {
            try SystemQuiescenceSources.appExtensionBundles("com.example.tunnel", under: root, owner: owner)
        }
        // An app without a plug-in directory simply has none.
        try manager.createDirectory(atPath: root + "/None.app/Contents", withIntermediateDirectories: true)
        let match = try add("A", "Tunnel", plist("com.example.tunnel"))
        let other = try add("B", "Other", plist("com.example.other"))
        #expect(try find() == [match])
        // A match that somebody else could change is refused, not skipped.
        #expect(throws: QuiescenceFailure.self) { try find(owner: getuid() + 1) }
        // One readable match beside a candidate that cannot be read: malformed, missing, unreadable, hidden.
        let info = other + "/Contents/Info.plist"
        try Data("not a plist".utf8).write(to: URL(fileURLWithPath: info))
        #expect(throws: QuiescenceFailure.self) { try find() }
        try manager.removeItem(atPath: info)
        #expect(throws: QuiescenceFailure.self) { try find() }
        _ = try add("B", "Other", plist("com.example.other"))
        #expect(chmod(info, 0) == 0)
        #expect(throws: QuiescenceFailure.self) { try find() }
        #expect(chmod(info, 0o644) == 0)
        #expect(try find() == [match])
        #expect(chmod(root + "/B.app/Contents/PlugIns", 0) == 0)
        #expect(throws: (any Error).self) { try find() }
    }

    static func kindName(_ type: Int) -> String {
        [0: "tunnel of unset type", 1: "packet tunnel", 2: "app-layer proxy"][type] ?? "unknown"
    }

    @Test func aTunnelOfUnsetTypeNeedsTheProofOfBothKinds() {
        let path = "/Applications/Example.app/Contents/PlugIns/Tunnel.appex"
        func untyped(state: String? = "Disconnected", status: String? = "Disconnected\n",
                     _ change: (FakeQuiescenceSources) -> Void = { _ in }) -> [String] {
            let sources = tunnel(type: 0, state: state, status: status)
            sources.appExtensions = { [path] }
            sources.signatureName = { $0 == path && $1 == "com.example.tunnel" }
            change(sources)
            return blockers(check(sources))
        }
        let label = "enabled tunnel of unset type \(F.first) (com.example.tunnel)"
        #expect(untyped() == [])
        // An installed system extension is the other known packaging.
        #expect(untyped { $0.appExtensions = { [] }; $0.extensions = Self.extensions([Self.tunnelRow]) } == [])
        // Listed and disconnected, by name: a missing row or status proves nothing.
        #expect(untyped(state: nil, status: nil) == ["\(label): not in the network service list"])
        #expect(untyped(status: nil) == ["\(label): status unreadable: no status"])
        #expect(untyped(state: "Connected", status: "Connected\n") == ["\(label): Connected"])
        #expect(untyped { $0.tunnelInterfaces = ["utun9"] } == ["tunnel interface utun9 holds an address"])
        #expect(untyped { $0.processList = [RunningProcess(pid: 40, path: "/x", identity: "com.example.tunnel")] }
            == ["\(label): its provider runs as 40"])
        // A provider that cannot be tied to that identity.
        #expect(untyped { $0.appExtensions = { [] } } == ["\(label): expected its provider as one installed extension, found 0"])
        #expect(untyped { $0.appExtensions = { [path, path + "2"] } } == ["\(label): expected its provider as one installed extension, found 2"])
        #expect(untyped { $0.appExtensions = { throw QuiescenceFailure("denied") } } == ["\(label): its provider is unreadable: denied"])
        #expect(untyped { $0.signatureName = { _, _ in false } } == ["\(label): its provider's code signature does not match"])
        #expect(untyped { $0.signatureName = { _, _ in throw QuiescenceFailure("boom") } } == ["\(label): its provider is unreadable: boom"])
    }

    @Test func onlyTheKnownDisconnectedShapeIsIdle() {
        let values = Self.idle.values
        #expect(Self.idle.isDisconnected)
        // The status alone, or any one value missing or different, is no proof.
        #expect(!NetworkSessionRecord(status: 3, values: values).isDisconnected)
        #expect(!NetworkSessionRecord(status: 1, values: [:]).isDisconnected)
        for key in ["Status", "NEStatus", "SessionState"] {
            var changed = values
            changed[key] = 2
            #expect(!NetworkSessionRecord(status: 1, values: changed).isDisconnected)
            changed[key] = nil
            #expect(!NetworkSessionRecord(status: 1, values: changed).isDisconnected)
        }
        // As read from a connected app-layer proxy, and the built-in IPSec client's own shape.
        #expect(!NetworkSessionRecord(status: 1, values: ["Status": 2, "NEStatus": 3, "SessionState": 4]).isDisconnected)
        #expect(!NetworkSessionRecord(status: 1, values: ["Status": 0, "IPSec.Status": 0]).isDisconnected)
    }

    @Test func aLateAnswerStillReleasesAndNothingNewIsAskedMeanwhile() async throws {
        let requests = DeadlineRequests(), released = ResultBox<Bool>()
        nonisolated(unsafe) var late: DispatchGroup?
        #expect(throws: QuiescenceFailure.self) {
            try requests.run(timeout: .milliseconds(10)) { group in
                group.enter()
                late = group
                return { released.set(true) }
            }
        }
        #expect(released.wait(.zero) == nil)
        #expect(throws: QuiescenceFailure.self) {
            try requests.run(timeout: .seconds(5)) { _ in Issue.record("made while one is unanswered"); return {} }
        }
        late?.leave()
        #expect(released.wait(.seconds(5)) == true)
        try await Task.sleep(for: .milliseconds(50))
        // A request that could not be made gives its slot back.
        #expect(throws: QuiescenceFailure.self) {
            try requests.run(timeout: .seconds(5)) { _ in throw QuiescenceFailure("no session") }
        }
        let done = ResultBox<Bool>()
        try requests.run(timeout: .seconds(5)) { _ in { done.set(true) } }
        #expect(done.wait(.zero) == true)
    }

    @Test func theSessionManagerHasNoRecordForAnUnknownConfiguration() {
        #expect(throws: QuiescenceFailure.self) { try NetworkSessions.record(UUID().uuidString) }
        #expect(throws: QuiescenceFailure.self) { try NetworkSessions.record("nonsense") }
    }

    @Test func recordNumbersAreFlattened() {
        let inner = xpc_dictionary_create(nil, nil, 0), outer = xpc_dictionary_create(nil, nil, 0)
        xpc_dictionary_set_int64(inner, "Status", 3)
        xpc_dictionary_set_value(outer, "IPSec", inner)
        xpc_dictionary_set_uint64(outer, "Status", 7)
        xpc_dictionary_set_string(outer, "Name", "x")
        #expect(NetworkSessions.numbers(in: outer) == ["IPSec.Status": 3, "Status": 7])
        #expect(NetworkSessions.numbers(in: xpc_int64_create(1)) == nil)
    }

    @Test(arguments: [0, 1, 2]) func aRunningProviderBlocks(type: Int) {
        let label = "enabled \(Self.kindName(type)) \(F.first) (com.example.tunnel)"
        func with(_ process: RunningProcess) -> [String] {
            let sources = tunnel(type: type)
            sources.extensions = Self.extensions([Self.tunnelRow])
            sources.processList = [process]
            return blockers(check(sources))
        }
        let runs = ["\(label): its provider runs as 40"]
        #expect(with(RunningProcess(pid: 40, path: Self.tunnelProcess)) == runs)
        // Running from elsewhere, the identity names it; unreadable, nothing rules it out.
        #expect(with(RunningProcess(pid: 40, path: "/x", identity: "com.example.tunnel")) == runs)
        #expect(with(RunningProcess(pid: 40, path: "/x", identity: nil)) == ["process 40 /x: signing identity unreadable"])
        #expect(with(RunningProcess(pid: 40, path: "/x", identity: "com.example.other")) == [])
        // Replaced while it runs: only the identity can name it.
        #expect(with(RunningProcess(pid: 40, path: nil, identity: "com.example.tunnel", command: "x")) == runs)
        #expect(with(RunningProcess(pid: 40, path: nil, identity: nil, command: "x")) == ["process 40 x: signing identity unreadable"])
    }

    @Test func anEnabledAppLayerProxyNeedsAnInstalledProviderAndNoOnDemand() {
        let label = "enabled app-layer proxy \(F.first) (com.example.tunnel)"
        let elsewhere = tunnel(type: 2)
        #expect(blockers(check(elsewhere)) == ["\(label): its provider is not an installed system extension"])
        let connected = tunnel(type: 2, state: "Connected"); connected.extensions = Self.extensions([Self.tunnelRow])
        #expect(blockers(check(connected)) == ["\(label): Connected"])
        let onDemand = tunnel(type: 2)
        onDemand.store = { F.archive([F.first: F.configuration(["VPN": F.vpn(onDemand: true, tunnelType: 2)])]) }
        #expect(blockers(check(onDemand)) == ["configuration \(F.first): enabled on-demand app-layer proxy (com.example.tunnel)"])
    }

    @Test func aProcessWhoseExecutableIsGoneIsStillIdentified() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("quiescence-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let copy = directory.appendingPathComponent("example-agent")
        try FileManager.default.copyItem(atPath: "/bin/sleep", toPath: copy.path)
        // The system refuses to run a copy that keeps Apple's signature.
        let signing = try ToolCommand.run("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", "com.example.agent", copy.path],
                                          timeout: .seconds(30))
        try #require(signing.status == .exited(0))
        let process = Process()
        process.executableURL = copy
        process.arguments = ["60"]
        try process.run()
        // Not `waitUntilExit`: this test goes on after a sleep, maybe on another
        // thread than the one that launched the child, and that wait has no limit.
        defer {
            for signal in [SIGTERM, SIGKILL] where process.isRunning {
                kill(process.processIdentifier, signal)
                let deadline = ContinuousClock.now.advanced(by: .seconds(10))
                while process.isRunning, ContinuousClock.now < deadline { usleep(10_000) }
            }
            #expect(!process.isRunning, "the child did not end")
        }
        // Started for good (its image loaded) before the file goes.
        try await Task.sleep(for: .milliseconds(500))
        #expect(process.isRunning)
        try FileManager.default.removeItem(at: copy)
        let pid = process.processIdentifier
        #expect(ProcessPath.read(pid) == .replaced)
        let listed = try #require(SystemQuiescenceSources().processes()?.first { $0.pid == pid })
        #expect(listed == RunningProcess(pid: pid, path: nil, identity: "com.example.agent", command: "example-agent"))
        // The restoration scan knows a staged file by its identity alone, and clears any other.
        func matches(_ staged: String) throws -> [String] {
            try #require(SystemProcessScanner(staged: [staged]).scan(under: "/nonexistent", sparing: nil)).matches
        }
        #expect(try matches("com.example.agent") == ["\(pid) com.example.agent (its file is gone)"])
        #expect(try matches("com.example.other") == [])
    }

    @Test func stagedIdentitiesAreExactlyTheStagedFiles() {
        let scanner = SystemProcessScanner()
        for file in SessionFile.allCases {
            #expect(scanner.isStaged(file.rawValue) && scanner.isStaged(file.rawValue + "-5555494456ed4291"))
        }
        for other in ["", "node", "ZeoVPN", "com.example.agent"] { #expect(!scanner.isStaged(other)) }
    }

    @Test func tunnelInterfaceNames() {
        for name in ["utun0", "utun12", "ppp0", "ipsec1", "tun3", "tap0"] { #expect(SystemQuiescenceSources.isTunnelName(name)) }
        for name in ["utun", "lo0", "en5", "bridge100", "utunx", "feth0"] { #expect(!SystemQuiescenceSources.isTunnelName(name)) }
        #expect(SystemQuiescenceSources().addressedTunnelInterfaces() != nil)
    }

    @Test func agentProcessesBlock() {
        let sources = FakeQuiescenceSources()
        sources.processList = [
            RunningProcess(pid: 10, path: "/usr/local/bin/openvpn"), RunningProcess(pid: 11, path: "/opt/example/bin/example-agent"),
            RunningProcess(pid: 12, path: "/bin/sh"),
        ]
        let policy = QuiescencePolicy(agentNames: ["example-agent"])
        #expect(blockers(check(sources, policy: policy)) == [
            "agent process 10 /usr/local/bin/openvpn", "agent process 11 /opt/example/bin/example-agent",
        ])
    }

    @Test func anAgentWhoseExecutableIsGoneBlocks() {
        func with(_ command: String?) -> [String] {
            let sources = FakeQuiescenceSources()
            sources.processList = [RunningProcess(pid: 10, path: nil, identity: "x", command: command)]
            return blockers(check(sources, policy: QuiescencePolicy(agentNames: ["example-long-agent"])))
        }
        #expect(with("openvpn") == ["agent process 10 openvpn"])
        #expect(with("example-long-ag") == ["agent process 10 example-long-ag"])
        #expect(with(nil) == ["agent process 10 (unnamed)"])
        #expect(with("example-long") == [])
    }

    @Test func theVerifiedFiltersOwnProcessIsSpared() {
        let sources = filtered()
        sources.processList = [
            RunningProcess(pid: 20, path: Self.bundlePath + "/Contents/MacOS/example-agent"),
            RunningProcess(pid: 21, path: "/elsewhere/example-agent"),
        ]
        let policy = QuiescencePolicy(filters: [F.allowed], agentNames: ["example-agent"])
        #expect(blockers(check(sources, policy: policy)) == ["agent process 21 /elsewhere/example-agent"])
    }

    @Test func unreadableProcessesAndSocketsBlock() {
        let sources = FakeQuiescenceSources()
        sources.processList = nil
        sources.port53 = nil
        #expect(blockers(check(sources)) == ["process list unreadable", "port 53 sockets unreadable"])
    }

    @Test func aPort53SocketBlocks() {
        let sources = FakeQuiescenceSources()
        sources.port53 = [(30, "/usr/local/sbin/example-dns")]
        #expect(blockers(check(sources)) == ["port 53 socket held by 30 /usr/local/sbin/example-dns"])
    }

    @Test func everyProblemIsListed() {
        let sources = FakeQuiescenceSources()
        sources.store = { F.archive([F.first: F.configuration(["DNSProxy": FixtureSection(["Enabled": true])])]) }
        sources.port53 = [(30, "/usr/local/sbin/example-dns")]
        #expect(blockers(check(sources)).count == 2)
    }
}

// MARK: The session's use of the result

struct FilteredQuiescence: QuiescenceChecking {
    static let filter = QuiescenceFilter(configuration: StoreFixture.first, providers: [StoreFixture.allowed],
                                         fingerprint: String(repeating: "a", count: 64))
    func check(_ point: QuiescencePoint) -> QuiescenceResult { .filtered([Self.filter]) }
}

@Suite struct QuiescenceStepTests {
    @Test func aFilteredResultPassesAndPublishesTheFilter() async throws {
        let harness = try SessionHarness(lane: passingLane, quiescence: FilteredQuiescence())
        harness.start()
        let result = await offPool { harness.step("quiescence-root") }
        #expect(result?["ok"] as? Bool == true)
        let filters = try #require(result?["filters"] as? [[String: Any]])
        #expect(filters.count == 1)
        #expect(filters.first?["configuration"] as? String == StoreFixture.first)
        #expect(filters.first?["fingerprint"] as? String == FilteredQuiescence.filter.fingerprint)
        let providers = filters.first?["providers"] as? [[String: String]]
        #expect(providers == [["bundle": StoreFixture.filterBundle, "team": StoreFixture.filterTeam]])
        harness.send("abort")
        #expect(isEnded(await offPool { harness.outcome() }))
        #expect(!harness.stagingPresent)
    }
}

// MARK: Host readers (unprivileged, against this machine)

@Suite struct HostQuiescenceReaderTests {
    @Test func listsThisProcessSockets() async throws {
        // A UDP socket bound to an ephemeral port is not port 53.
        let held = await offPool { () -> Bool? in
            let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            defer { close(fd) }
            var address = sockaddr_in()
            address.sin_family = sa_family_t(AF_INET)
            address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
            address.sin_port = 0
            let bound = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            }
            guard bound == 0 else { return nil }
            return HostSockets.holdsPort53(getpid())
        }
        #expect(held == false)
    }

    @Test func aGoneProcessHoldsNothing() async {
        #expect(await offPool { HostSockets.socketDescriptors(Int32.max) } == [])
    }

    @Test func refusesASymlinkOrAUserOwnedFile() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let file = directory + "/store.plist"
        FileManager.default.createFile(atPath: file, contents: Data("x".utf8))
        // The target passes every other check (root-owned, not group or
        // world writable, regular), so only the refusal to follow refuses it.
        try FileManager.default.createSymbolicLink(atPath: directory + "/link", withDestinationPath: "/usr/bin/true")
        let results = await offPool { () -> [Bool] in
            [file, directory + "/link"].map { path in
                (try? SystemQuiescenceSources.readRootFile(path, limit: 1 << 20)) == nil
            }
        }
        #expect(results == [true, true])
    }

    /// The real store is root-owned and world-readable, so a store that exists
    /// but cannot be read unprivileged is a failure, not a skip.
    @Test(.enabled(if: FileManager.default.fileExists(atPath: NetworkExtensionStore.path), "this Mac has a network extension store"))
    func readsAndParsesTheRealStore() async throws {
        let store = try await offPool {
            Result { try SystemQuiescenceSources.readRootFile(NetworkExtensionStore.path, limit: BinaryPlist.maximumBytes) }
        }.get()
        _ = try KeyedArchive(try BinaryPlist.parse(store))
    }
}
