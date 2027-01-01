import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private func policyJSON(_ exclude: String, schemaVersion: String = "1") -> String {
    "{\"payload\":{\"routes\":{\"exclude\":\(exclude)}},\"schemaVersion\":\(schemaVersion)}"
}

private func fileJSON(_ networkPolicyExtension: String) -> Data {
    Data(rootJSON(profiles: [profileObjectJSON(id: Fixtures.idA, networkPolicyExtension: networkPolicyExtension)]).utf8)
}

private func bothJSON(_ exclude: String, _ include: String, schemaVersion: String = "2") -> String {
    "{\"payload\":{\"routes\":{\"exclude\":\(exclude),\"include\":\(include)}},\"schemaVersion\":\(schemaVersion)}"
}

private func namesJSON(_ names: String, servers: String = "[]", exclude: String = "[]", include: String = "[]", version: Int = 3) -> String {
    #"{"payload":{"dns":{"extraDomains":\#(names),"servers":\#(servers)},"routes":{"exclude":\#(exclude),"include":\#(include)}},"schemaVersion":\#(version)}"#
}

private func profile(leavingOut routes: [String], adding added: [String] = [], names: [String] = [], servers: [String] = [],
                     usesRoutes: Bool = true, usesNames: Bool = true) throws -> VPNProfile {
    try VPNProfile(
        id: #require(ProfileID(rawValue: Fixtures.idA)),
        displayName: "Work VPN",
        backend: .openConnect,
        endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)],
        networkPolicyExtension: NetworkPolicy.leavingOut(routes.map { try #require(IPPrefix(rawValue: $0)) },
                                                    adding: added.map { try #require(IPPrefix(rawValue: $0)) },
                                                    names: names.map { try #require(DNSDomain(rawValue: $0)) },
                                                    servers: servers.map { try #require(IPAddressLiteral(rawValue: $0)) },
                                                    usesGatewayRoutes: usesRoutes, usesGatewayNames: usesNames)
    )
}

@Suite("ProfileStore: the network policy of a profile")
struct NetworkPolicyExtensionTests {
    @Test("a policy is written as its versioned envelope, in address order, and read back")
    func goldenBytes() throws {
        let catalog = try Fixtures.catalog(profile(leavingOut: ["198.51.100.0/24", "192.0.2.0/25"]))
        let data = try ProfilesCodec.encode(catalog)
        #expect(data == fileJSON(policyJSON(#"["192.0.2.0/25","198.51.100.0/24"]"#)))
        #expect(try ProfilesCodec.decodeStrict(data).get() == catalog)
    }

    @Test("clearing the last route gives the bytes of a profile that never had a policy")
    func clearing() throws {
        #expect(try ProfilesCodec.encode(Fixtures.catalog(profile(leavingOut: []))) == fileJSON("null"))
    }

    @Test("a version that never existed is refused, whatever the payload", arguments: ["0", "-1", "1.0", "5.0", "\"1\"", "null"])
    func unknownVersion(version: String) {
        #expect(ProfilesCodec.decodeStrict(fileJSON(policyJSON(#"["192.0.2.0/24"]"#, schemaVersion: version))).failureReason
            == .validationFailed(.unsupportedExtension))
    }

    @Test("a list that is empty, repeated, not canonical or not a list is refused", arguments: [
        "[]", "null", #""192.0.2.0/24""#, "[1]", #"["192.0.2.1/24"]"#, #"["192.0.2.0"]"#, #"["192.0.2.0/024"]"#,
        #"["192.0.2.0/24","192.0.2.0/24"]"#, #"["2001:DB8::/32"]"#,
    ])
    func invalidList(list: String) {
        #expect(ProfilesCodec.decodeStrict(fileJSON(policyJSON(list))).failureReason == .validationFailed(.invalidExtension))
    }

    @Test("65 routes are refused, 64 are read")
    func bound() throws {
        func list(_ count: Int) -> String { "[" + (0..<count).map { "\"198.51.100.\($0)/32\"" }.joined(separator: ",") + "]" }
        #expect(ProfilesCodec.decodeStrict(fileJSON(policyJSON(list(65)))).failureReason == .validationFailed(.invalidExtension))
        #expect(try ProfilesCodec.decodeStrict(fileJSON(policyJSON(list(64)))).get().profiles.first?
            .networkPolicyExtension?.excludedRoutes.count == 64)
    }

    @Test("an unknown key is refused at every level, never dropped", arguments: [
        #"{"payload":{"routes":{"exclude":["192.0.2.0/24"]}},"schemaVersion":1,"extra":1}"#,
        #"{"payload":{"routes":{"exclude":["192.0.2.0/24"]},"dns":{}},"schemaVersion":1}"#,
        #"{"payload":{"routes":{"exclude":["192.0.2.0/24"],"include":[]}},"schemaVersion":1}"#,
        #"{"payload":{},"schemaVersion":1}"#,
        #"{"payload":{"routes":{}},"schemaVersion":1}"#,
    ])
    func unknownKeys(policy: String) {
        #expect(ProfilesCodec.decodeStrict(fileJSON(policy)).failureReason == .unknownKeys)
    }

    @Test("added routes are version 2 with both lists; without them the bytes are version 1 again")
    func addedRoutes() throws {
        for (off, added, json) in [
            (["203.0.113.0/24"], ["198.51.100.0/24", "192.0.2.0/24"], bothJSON(#"["203.0.113.0/24"]"#, #"["192.0.2.0/24","198.51.100.0/24"]"#)),
            ([], ["192.0.2.0/24"], bothJSON("[]", #"["192.0.2.0/24"]"#)),
            (["203.0.113.0/24"], [], policyJSON(#"["203.0.113.0/24"]"#)),
        ] {
            let catalog = try Fixtures.catalog(profile(leavingOut: off, adding: added))
            let data = try ProfilesCodec.encode(catalog)
            #expect(data == fileJSON(json))
            #expect(try ProfilesCodec.decodeStrict(data).get() == catalog)
        }
    }

    @Test("version 2 without an added route, with a list no profile can hold, or without a member is refused")
    func invalidAdded() {
        let one = #"["192.0.2.0/24"]"#
        for bad in [bothJSON(one, "[]"), bothJSON("[]", "[]"), bothJSON(one, one), bothJSON("[]", #"["0.0.0.0/0"]"#), bothJSON("[]", "null"),
                    bothJSON("null", one), bothJSON("[]", #"["192.0.2.1/24"]"#), bothJSON("[]", #"["192.0.2.0/24","192.0.2.0/24"]"#)] {
            #expect(ProfilesCodec.decodeStrict(fileJSON(bad)).failureReason == .validationFailed(.invalidExtension), "\(bad)")
        }
        #expect(ProfilesCodec.decodeStrict(fileJSON(policyJSON(one, schemaVersion: "2"))).failureReason == .unknownKeys)
        #expect(ProfilesCodec.decodeStrict(fileJSON(bothJSON("[]", one, schemaVersion: "1"))).failureReason == .unknownKeys)
    }

    @Test("added names are version 3 with every list; without them the bytes are those of the older version again")
    func addedNames() throws {
        for (off, added, names, json) in [
            ([], [], ["lab.example", "corp.example"], namesJSON(#"["corp.example","lab.example"]"#)),
            (["203.0.113.0/24"], ["192.0.2.0/24"], ["corp.example"],
             namesJSON(#"["corp.example"]"#, exclude: #"["203.0.113.0/24"]"#, include: #"["192.0.2.0/24"]"#)),
            (["203.0.113.0/24"], [], ["corp.example"], namesJSON(#"["corp.example"]"#, exclude: #"["203.0.113.0/24"]"#)),
            ([], ["192.0.2.0/24"], [], bothJSON("[]", #"["192.0.2.0/24"]"#)),
        ] {
            let catalog = try Fixtures.catalog(profile(leavingOut: off, adding: added, names: names))
            let data = try ProfilesCodec.encode(catalog)
            #expect(data == fileJSON(json))
            #expect(try ProfilesCodec.decodeStrict(data).get() == catalog)
        }
    }

    @Test("version 3 without a name, with a name no profile can add, or without a member is refused")
    func invalidNames() {
        for bad in ["[]", "null", #""corp.example""#, "[1]", #"["corp"]"#, #"["Corp.example"]"#, #"["corp.example."]"#, #"["office.local"]"#,
                    #"["2.0.192.in-addr.arpa"]"#, #"["corp.example","corp.example"]"#] {
            #expect(ProfilesCodec.decodeStrict(fileJSON(namesJSON(bad))).failureReason == .validationFailed(.invalidExtension), "\(bad)")
        }
        let one = #"["corp.example"]"#
        for unknown in [
            namesJSON(one, version: 1), namesJSON(one, version: 2), bothJSON("[]", #"["192.0.2.0/24"]"#, schemaVersion: "3"),
            #"{"payload":{"dns":{},"routes":{"exclude":[],"include":[]}},"schemaVersion":3}"#,
            #"{"payload":{"dns":{"extraDomains":["corp.example"],"search":[],"servers":[]},"routes":{"exclude":[],"include":[]}},"schemaVersion":3}"#,
            #"{"payload":{"dns":{"extraDomains":["corp.example"]},"routes":{"exclude":[],"include":[]}},"schemaVersion":3}"#,
            #"{"payload":{"dns":{"extraDomains":["corp.example"],"servers":[]},"routes":{"exclude":[]}},"schemaVersion":3}"#,
        ] {
            #expect(ProfilesCodec.decodeStrict(fileJSON(unknown)).failureReason == .unknownKeys, "\(unknown)")
        }
        #expect(ProfilesCodec.decodeStrict(fileJSON(#"{"payload":{"dns":[],"routes":{"exclude":[],"include":[]}},"schemaVersion":3}"#)).failureReason
            == .validationFailed(.invalidExtension))
    }

    @Test("own DNS servers are version 3 too, in the user's order; one no profile can use is refused")
    func servers() throws {
        let catalog = try Fixtures.catalog(profile(leavingOut: [], servers: ["198.51.100.54", "198.51.100.53"]))
        let data = try ProfilesCodec.encode(catalog)
        #expect(data == fileJSON(namesJSON("[]", servers: #"["198.51.100.54","198.51.100.53"]"#)))
        #expect(try ProfilesCodec.decodeStrict(data).get() == catalog)
        for bad in ["null", "[1]", #"["dns.example"]"#, #"["2001:db8::53"]"#, #"["0.0.0.0"]"#, #"["198.51.100.53","198.51.100.53"]"#,
                    #"["198.51.100.1","198.51.100.2","198.51.100.3","198.51.100.4"]"#] {
            #expect(ProfilesCodec.decodeStrict(fileJSON(namesJSON("[]", servers: bad))).failureReason == .validationFailed(.invalidExtension), "\(bad)")
        }
    }

    private func switchesJSON(_ routes: String, _ names: String, exclude: String = "[]", include: String = "[]", own: String = "[]", version: Int = 4) -> String {
        #"{"payload":{"dns":{"extraDomains":\#(own),"servers":[],"usePushedDomains":\#(names)},"routes":{"exclude":\#(exclude),"include":\#(include),"usePushed":\#(routes)}},"schemaVersion":\#(version)}"#
    }

    @Test("a VPN that does not use the gateway's routes or names is version 4 with every member; with both on the older bytes are back")
    func gatewaySwitches() throws {
        let one = #"["192.0.2.0/24"]"#, name = #"["corp.example"]"#
        for (routes, names, added, own, json) in [
            (false, true, [], [], switchesJSON("false", "true")), (true, false, [], [], switchesJSON("true", "false")),
            (false, false, ["192.0.2.0/24"], ["corp.example"], switchesJSON("false", "false", include: one, own: name)),
            (true, true, [], ["corp.example"], namesJSON(name)),
        ] as [(Bool, Bool, [String], [String], String)] {
            let catalog = try Fixtures.catalog(profile(leavingOut: [], adding: added, names: own, usesRoutes: routes, usesNames: names))
            let data = try ProfilesCodec.encode(catalog)
            #expect(data == fileJSON(json))
            #expect(try ProfilesCodec.decodeStrict(data).get() == catalog)
        }
        // Both on belongs in an older version, and a switch is never a number or missing.
        for bad in [switchesJSON("true", "true"), switchesJSON("true", "true", own: name), switchesJSON("0", "true"), switchesJSON("false", "null"),
                    switchesJSON("false", "true", include: #"["0.0.0.0/0"]"#)] {
            #expect(ProfilesCodec.decodeStrict(fileJSON(bad)).failureReason == .validationFailed(.invalidExtension), "\(bad)")
        }
        for unknown in [switchesJSON("false", "true", version: 3), namesJSON(name, version: 4)] {
            #expect(ProfilesCodec.decodeStrict(fileJSON(unknown)).failureReason == .unknownKeys, "\(unknown)")
        }
    }

    @Test("a payload of another shape is refused", arguments: [
        #"{"payload":"AA","schemaVersion":1}"#, #"{"payload":{"routes":[]},"schemaVersion":1}"#, "[]", "1",
    ])
    func otherShapes(policy: String) {
        #expect(ProfilesCodec.decodeStrict(fileJSON(policy)).failureReason == .validationFailed(.invalidExtension))
    }

    @Test("the store writes a policy, reloads it, and is back at the earlier bytes once it is cleared")
    func storeRoundTrip() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        let plain = try profile(leavingOut: [])
        try await store.upsert(plain)
        let before = try Data(contentsOf: files.paths.profilesFile)

        let changed = try profile(leavingOut: ["192.0.2.0/24"])
        try await store.upsert(changed)
        let reloaded = ProfileStore(paths: files.paths)
        try await reloaded.load()
        #expect(try await reloaded.profile(id: plain.id) == changed)

        try await reloaded.upsert(plain)
        #expect(try Data(contentsOf: files.paths.profilesFile) == before)
    }
}

@Suite("ProfileStore: own hostnames of a profile")
struct HostEntryStorageTests {
    private static func json(_ hosts: String) -> Data {
        fileJSON(#"{"payload":{"dns":{"extraDomains":[],"servers":[],"usePushedDomains":true},"hosts":\#(hosts),"routes":{"exclude":[],"include":[],"usePushed":true}},"schemaVersion":5}"#)
    }

    @Test("they are version 5, in the order of their names, and read back")
    func roundTrip() throws {
        let entries = try [HostEntry(name: "web.example.com", address: "192.0.2.11"), HostEntry(name: "git.example.com", address: "192.0.2.10")]
        var plain = try profile(leavingOut: [])
        plain = try VPNProfile(
            id: plain.id, displayName: plain.displayName, backend: plain.backend, endpoints: plain.endpoints,
            networkPolicyExtension: NetworkPolicy(excludedRoutes: [], hostEntries: entries))
        let catalog = try Fixtures.catalog(plain)
        let data = try ProfilesCodec.encode(catalog)
        #expect(data == Self.json(#"[{"address":"192.0.2.10","name":"git.example.com"},{"address":"192.0.2.11","name":"web.example.com"}]"#))
        #expect(try ProfilesCodec.decodeStrict(data).get() == catalog)
    }

    @Test("an entry that is not in its one form, or no entry at all, refuses the profile", arguments: [
        "[]", "null", #"["git.example.com"]"#, #"[{"address":"192.0.2.10","name":"Git.example.com"}]"#,
        #"[{"address":"192.0.2.10","name":"git"}]"#, #"[{"address":"0.0.0.0","name":"git.example.com"}]"#,
        #"[{"address":"192.0.2.10","name":"git.example.com"},{"address":"192.0.2.11","name":"git.example.com"}]"#,
    ])
    func refused(hosts: String) {
        #expect(ProfilesCodec.decodeStrict(Self.json(hosts)).failureReason == .validationFailed(.invalidExtension))
    }

    @Test("a member of an entry that is not known refuses the profile")
    func unknownMember() {
        let hosts = #"[{"address":"192.0.2.10","name":"git.example.com","port":53}]"#
        #expect(ProfilesCodec.decodeStrict(Self.json(hosts)).failureReason == .unknownKeys)
    }
}
