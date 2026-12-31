#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #4 M7: made-up settings only, never this Mac's.
@Suite("DNS settings of other programs", .timeLimit(.minutes(1)))
struct DNSInventoryTests {
    private static func domain(_ text: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: text)) }

    private static func service(_ names: [String], _ servers: [String]) -> [String: Any] {
        ["SupplementalMatchDomains": names, "ServerAddresses": servers]
    }

    private static func key(_ name: String) -> String { "State:/Network/Service/\(name)/DNS" }

    @Test("the same and a narrower name overlap; a wider one, a similar one and Zeo's own entry do not")
    func overlaps() throws {
        let inventory = DNSInventory(store: [
            Self.key("a"): Self.service(["Office.Example."], ["192.0.2.53"]),
            Self.key("b"): Self.service(["lab.office.example", "example", "notoffice.example", ""], ["192.0.2.54"]),
            ZeoResolverKeys.prefix + "0123456789abcdef0123456789abcdef/DNS": Self.service(["office.example"], ["198.51.100.53"]),
        ], files: [("office.example", "nameserver 192.0.2.55\nport 5353\n")])
        let found = inventory.overlaps([try Self.domain("office.example")])
        #expect(found == [
            .init(name: "office.example", servers: ["192.0.2.53"]),
            .init(name: "lab.office.example", servers: ["192.0.2.54"]),
            .init(name: "office.example", servers: ["192.0.2.55 port 5353"]),
        ])
        #expect(inventory.isComplete && inventory.localServers.isEmpty)
        #expect(inventory.overlaps([]).isEmpty)
    }

    @Test("a name with an underscore is compared like any other, and an entry's own port is shown")
    func underscoreAndPort() throws {
        var service = Self.service(["_msdcs.office.example"], ["192.0.2.53", "192.0.2.54.5354"])
        service["ServerPort"] = 5353
        let inventory = DNSInventory(store: [Self.key("a"): service], files: [("office.example", "nameserver 192.0.2.55\nport 53\n")])
        #expect(inventory.overlaps([try Self.domain("office.example")]) == [
            .init(name: "_msdcs.office.example", servers: ["192.0.2.53 port 5353", "192.0.2.54 port 5354"]),
            .init(name: "office.example", servers: ["192.0.2.55"]),
        ])
        #expect(inventory.isComplete)
        service["ServerPort"] = 0
        let unread = DNSInventory(store: [Self.key("a"): service], files: [("office.example", "nameserver 192.0.2.55\nport none\n")])
        #expect(!unread.isComplete)
        #expect(unread.entries == [
            .init(names: ["_msdcs.office.example"], servers: ["192.0.2.53 (port unknown)", "192.0.2.54 port 5354"]),
            .init(names: ["office.example"], servers: ["192.0.2.55 (port unknown)"]),
        ])
    }

    @Test("a letter that only becomes an ASCII one in lowercase makes no overlap")
    func kelvinSign() throws {
        let inventory = DNSInventory(store: [Self.key("a"): Self.service(["\u{212A}.office.example", "K.office.example"], ["192.0.2.53"])], files: [])
        #expect(inventory.entries.map(\.names) == [["k.office.example"]])
        #expect(!inventory.isComplete)
    }

    @Test("an entry without match names is the network's own and no finding")
    func ordinaryService() throws {
        let inventory = DNSInventory(store: [Self.key("wifi"): ["ServerAddresses": ["192.0.2.1"]]], files: [])
        #expect(inventory.entries.isEmpty && inventory.isComplete)
    }

    @Test("only loopback servers count as programs on this Mac")
    func localServers() {
        let inventory = DNSInventory(store: [DNSInventory.globalKey: ["ServerAddresses": ["127.0.0.1", "::1", "192.0.2.1", "2001:db8::1"]]], files: [])
        #expect(inventory.localServers.map(\.rawValue) == ["127.0.0.1", "::1"])
        #expect(inventory.isComplete)
    }

    @Test("what cannot be read makes the result incomplete and keeps the rest")
    func incomplete() throws {
        let good = Self.service(["office.example"], ["192.0.2.53"])
        #expect(!DNSInventory(store: nil, files: []).isComplete)
        #expect(!DNSInventory(store: [:], files: [], isEveryFile: false).isComplete)
        let bad: [Any] = ["text", ["SupplementalMatchDomains": 1], Self.service(["under score.example"], []), Self.service(["a..example"], []),
                          Self.service(["a.example"], ["not an address"]), Self.service(["a.example"], Array(repeating: "192.0.2.1", count: DNSInventory.maximumServersPerEntry + 1))]
        for value in bad {
            let inventory = DNSInventory(store: [Self.key("a"): value, Self.key("b"): good], files: [])
            #expect(!inventory.isComplete)
            #expect(inventory.overlaps([try Self.domain("office.example")]).count == 1)
        }
        #expect(!DNSInventory(store: [DNSInventory.globalKey: "text"], files: []).isComplete)
        for servers in [["name.example"], Array(repeating: "192.0.2.1", count: DNSInventory.maximumServersPerEntry + 1)] {
            #expect(!DNSInventory(store: [DNSInventory.globalKey: ["ServerAddresses": servers]], files: []).isComplete)
        }
        #expect(!DNSInventory(store: [:], files: [("office.example", nil)]).isComplete)
        let many = Dictionary(uniqueKeysWithValues: (0...DNSInventory.maximumEntries).map { (Self.key("s\($0)"), good as Any) })
        let cut = DNSInventory(store: many, files: [])
        #expect(!cut.isComplete && cut.entries.count == DNSInventory.maximumEntries)
    }

    @Test("servers: an address, with a port or a link-local interface; anything else is left out")
    func servers() throws {
        let interface = "fe80::1%en0"
        let inventory = DNSInventory(store: [Self.key("a"): Self.service(["office.example"],
            ["192.0.2.53", "192.0.2.53.5353", interface, "2001:db8::1%en0", "192.0.2.53.0", "192.0.2.53.99999", "x\ny"])], files: [])
        #expect(inventory.entries.first?.servers == ["192.0.2.53", "192.0.2.53 port 5353", interface])
        #expect(!inventory.isComplete)
    }

    @Test("a resolver file names its domain itself, or by its name")
    func resolverFile() throws {
        let text = "# nameserver 192.0.2.1\n nameserver 192.0.2.2\nnameserver\t192.0.2.53\ndomain lab.example\nsearch other.example\n"
        let inventory = DNSInventory(store: [:], files: [("anything", text), ("office.example", "nameserver 192.0.2.54")])
        #expect(inventory.entries == [
            .init(names: ["lab.example"], servers: ["192.0.2.53"]),
            .init(names: ["office.example"], servers: ["192.0.2.54"]),
        ])
    }

    @Test("only a line feed ends a line, so a comment stays one")
    func commentWithOtherBreaks() throws {
        let text = "# \u{85}nameserver 192.0.2.1\u{B}\u{C}nameserver 192.0.2.2\r\nnameserver 192.0.2.53\r\ndomain lab.example\r\n"
        let inventory = DNSInventory(store: [:], files: [("office.example", text)])
        #expect(inventory.entries == [.init(names: ["lab.example"], servers: ["192.0.2.53"])])
        #expect(inventory.isComplete)
    }

    @Test("a link, a folder, a pipe and a large file are not read")
    func folder() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("dns-inventory-" + UUID().uuidString)
        let missing = DNSInventory.resolverFiles(in: folder.path)
        #expect(missing.files.isEmpty && missing.isComplete)
        try FileManager.default.createDirectory(at: folder.appendingPathComponent("b-folder"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("one".utf8).write(to: folder.appendingPathComponent("a-file"))
        try Data("hidden".utf8).write(to: folder.appendingPathComponent(".hidden"))
        try FileManager.default.createSymbolicLink(at: folder.appendingPathComponent("c-link"), withDestinationURL: folder.appendingPathComponent("a-file"))
        try Data(repeating: 0x61, count: DNSInventory.maximumFileBytes + 1).write(to: folder.appendingPathComponent("d-large"))
        try Data([0xff, 0xfe]).write(to: folder.appendingPathComponent("e-bytes"))
        try #require(mkfifo(folder.appendingPathComponent("f-pipe").path, 0o600) == 0)
        let (files, isComplete) = DNSInventory.resolverFiles(in: folder.path)
        #expect(isComplete)
        #expect(files.map(\.name) == ["a-file", "b-folder", "c-link", "d-large", "e-bytes", "f-pipe"])
        #expect(files.map(\.text) == ["one", nil, nil, nil, "\u{FF}\u{FE}", nil])
        #expect(!DNSInventory.resolverFiles(in: folder.appendingPathComponent("a-file").path).isComplete)
        for index in 0..<DNSInventory.maximumFiles { try Data().write(to: folder.appendingPathComponent("n\(index)")) }
        let many = DNSInventory.resolverFiles(in: folder.path)
        #expect(!many.isComplete && many.files.count == DNSInventory.maximumFiles)
    }
}
#endif
