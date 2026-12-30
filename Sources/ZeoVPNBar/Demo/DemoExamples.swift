import CredentialStore
import Foundation
import LocalChecks
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// The invented VPNs and checks. Every start of the demo begins with them.
struct DemoExamples: Sendable {
    let profiles: [VPNProfile]
    let hidden: ProfileID
    /// Asked to connect at the start.
    let connecting: [ProfileID]
    let saved: [CredentialItemKey: CredentialBinding]
    let engine: DemoEngine
    let checks: [CheckDefinition]
    /// Run once at the start, so that they show a result.
    let checksToRun: [CheckDefinition]
    let checkAnswers = CheckExamples(addresses: [IPAddressLiteral(rawValue: "198.51.100.14")].compactMap(\.self), refusedPorts: [5432])

    private struct Unavailable: Error {}

    private static func need<T>(_ value: T?) throws -> T {
        guard let value else { throw Unavailable() }
        return value
    }

    init() throws {
        func profile(_ name: String, _ host: String, isPortal: Bool = false) throws -> VPNProfile {
            // The digest of no real key.
            let pin = try Self.need(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
            let settings = try OpenConnectSettings(
                engineProtocol: isPortal ? .globalProtect : .anyConnect, gpEntry: isPortal ? .gateway : nil, authGroup: nil,
                username: VPNUsername(rawValue: "alex"), serverPins: [pin], clientIdentityID: nil
            )
            return try VPNProfile(displayName: name, backend: .openConnect, endpoints: [VPNEndpoint(host: host, port: 443)],
                                  backendExtension: .openConnect(settings))
        }
        func script(_ course: DemoScript.Course, unit: Int, address: String, routes: [String], domain: String = "corp.example.com",
                    dnsInUse: String? = nil) throws -> DemoScript {
            let metadata = try EngineNetworkMetadata(
                ipv4: IPv4Assignment(address: Self.need(IPAddressLiteral(rawValue: address)), netmask: Self.need(IPAddressLiteral(rawValue: "255.255.255.0"))),
                ipv6: nil, mtu: 1_400, dnsServers: [Self.need(IPAddressLiteral(rawValue: dnsInUse ?? "192.0.2.53"))],
                defaultDomain: DNSDomain(rawValue: domain), splitDNSDomains: [],
                ipv4SplitInclude: routes.map { try Self.need(IPPrefix(rawValue: $0)) }, ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
                gatewayAddress: Self.need(IPAddressLiteral(rawValue: "203.0.113.1")), overflow: []
            )
            return try DemoScript(course: course, interface: Self.need(TunnelInterfaceName(rawValue: "utun\(unit)")), metadata: metadata,
                                  usesDNS: dnsInUse != nil)
        }

        let work = try profile("Work VPN", "vpn.example.com")
        let client = try profile("Client Portal", "portal.example.net", isPortal: true)
        let staging = try profile("Staging", "staging.example.com")
        let lab = try profile("Lab", "lab.example.org")
        let office = try profile("Office", "office.example.com")
        let dataCentre = try profile("Data Centre", "dc.example.net")
        let backup = try profile("Backup Site", "backup.example.org")
        profiles = [work, client, staging, lab, office, dataCentre, backup]
        hidden = backup.id
        connecting = [work, client, staging, lab, office].map(\.id)
        saved = Dictionary(uniqueKeysWithValues: [work, client, lab, office, dataCentre, backup].map {
            (CredentialItemKey(profileID: $0.id, slotID: DemoEngine.loginPassword), CredentialBinding(profile: $0))
        })

        let question = try GatewayAuthForm(
            promptID: Self.need(ChallengePromptID(rawValue: 1)), formID: Self.need(GatewayFormID(rawValue: GatewayAuthForm.challengeFormID)),
            message: "Enter the 6-digit code from your authenticator app.", banner: nil, errorText: nil,
            fields: [.init(name: Self.need(GatewayAuthFieldName(rawValue: "code")), label: "Code", kind: .password)]
        )
        let usual = ["198.51.100.0/24"]
        engine = try DemoEngine(
            scripts: [
                work.id: script(.connects, unit: 256, address: "192.0.2.10", routes: usual, dnsInUse: "198.51.100.53"),
                client.id: script(.asks(question), unit: 257, address: "192.0.2.21", routes: ["203.0.113.64/26"]),
                staging.id: script(.connects, unit: 258, address: "192.0.2.32", routes: ["203.0.113.128/26"]),
                // Lies within the addresses of Work VPN.
                lab.id: script(.connects, unit: 259, address: "192.0.2.43", routes: ["198.51.100.128/25"], domain: "lab.example.org"),
                office.id: script(.fails(.pinMismatch), unit: 260, address: "192.0.2.54", routes: ["203.0.113.192/27"]),
                dataCentre.id: script(.connects, unit: 261, address: "192.0.2.65", routes: ["203.0.113.224/28"]),
                backup.id: script(.connects, unit: 262, address: "192.0.2.76", routes: ["203.0.113.240/28"]),
            ],
            other: script(.connects, unit: 263, address: "192.0.2.87", routes: ["203.0.113.32/27"])
        )

        let passes = try CheckDefinition(kind: .tcpConnect(VPNEndpoint(host: "intranet.example.com", port: 443), expect: .connects))
        let fails = try CheckDefinition(kind: .tcpConnect(VPNEndpoint(host: "db.example.com", port: 5432), expect: .connects))
        let waits = try CheckDefinition(kind: .systemLookup(name: Self.need(DNSDomain(rawValue: "wiki.example.com")), expect: .anyAddress))
        checks = [passes, fails, waits]
        checksToRun = [passes, fails]
    }
}
