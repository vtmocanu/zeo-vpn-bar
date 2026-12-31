import VPNCore
import VPNRuntime

/// The only gateway-text input accepted by shared renderers. Construction
/// replaces invisible/breaking scalars and applies a finite character cap.
struct GatewayDisplayText: Equatable, Sendable {
    let value: String

    init(_ text: String, maximumCharacters: Int) {
        value = String(DisplayText.sanitize(text).prefix(max(0, maximumCharacters)))
    }
}

/// The store's profile names by ID, sanitized, for naming the profile whose
/// route holds a skipped prefix.
enum RouteOwnerNames {
    static func of(_ profiles: [VPNProfile]) -> [ProfileID: String] {
        Dictionary(profiles.map { ($0.id, DisplayText.sanitize($0.displayName)) }, uniquingKeysWith: { first, _ in first })
    }
}

struct ConnectionDisplayRow: Equatable, Sendable {
    let id: String
    let title: String
    let values: [GatewayDisplayText]
}

struct ConnectionDetailsDisplay: Equatable, Sendable {
    let interface: GatewayDisplayText?
    let isReconnecting: Bool
    let hostsApplied: Bool
    let hostRows: [ConnectionDisplayRow]
    let receivedRows: [ConnectionDisplayRow]
    let overflow: Bool
    let diagnostics: [GatewayDisplayText]
    /// That the app does not watch this connection.
    let healthNote: String?
    #if ZEOVPN_ROUTE_SLICE
    /// Set by the profile page. Nil until the helper has reported.
    var cards: RouteCardsDisplay?
    #endif

    /// The received rows about the tunnel's addresses, not its routes or DNS.
    static let addressRows: Set<String> = ["ipv4-mask", "ipv6-prefix", "gateway"]

    init(_ details: RuntimeConnectionDetails) {
        interface = details.interfaceName.map { GatewayDisplayText($0.rawValue, maximumCharacters: 32) }
        isReconnecting = details.isReconnecting
        hostsApplied = details.interfaceName != nil
        healthNote = AppModel.healthNote(details)
        diagnostics = details.diagnostics.suffix(16).map {
            GatewayDisplayText($0.rawValue, maximumCharacters: EngineDiagnosticLine.maximumBytes)
        }
        guard let metadata = details.metadata else {
            hostRows = []
            receivedRows = []
            overflow = false
            return
        }
        func row(_ id: String, _ title: String, _ values: [String]) -> ConnectionDisplayRow {
            ConnectionDisplayRow(id: id, title: title,
                values: values.map { GatewayDisplayText($0, maximumCharacters: 253) })
        }
        var hosts: [ConnectionDisplayRow] = []
        var received: [ConnectionDisplayRow] = []
        if let ipv4 = metadata.ipv4 {
            hosts.append(row("ipv4", "IPv4 host address", [ipv4.address.rawValue + "/32"]))
            received.append(row("ipv4-mask", "Pushed IPv4 netmask", [ipv4.netmask.rawValue]))
        }
        if let ipv6 = metadata.ipv6 {
            hosts.append(row("ipv6", "IPv6 host address", [ipv6.address.rawValue + "/128"]))
            received.append(row("ipv6-prefix", "Pushed IPv6 prefix length", [String(ipv6.prefixLength)]))
        }
        hosts.append(row("mtu", "MTU", [String(metadata.mtu)]))
        received.append(row("gateway", "Gateway address", [metadata.gatewayAddress.rawValue]))
        received.append(row("dns", "DNS servers", metadata.dnsServers.map(\.rawValue)))
        received.append(row("default-domain", "Default domain", metadata.defaultDomain.map { [$0.rawValue] } ?? []))
        received.append(row("split-domains", "Split DNS domains", metadata.splitDNSDomains.map(\.rawValue)))
        received.append(row("ipv4-include", "IPv4 split include", metadata.ipv4SplitInclude.map(\.rawValue)))
        received.append(row("ipv4-exclude", "IPv4 split exclude", metadata.ipv4SplitExclude.map(\.rawValue)))
        received.append(row("ipv6-include", "IPv6 split include", metadata.ipv6SplitInclude.map(\.rawValue)))
        received.append(row("ipv6-exclude", "IPv6 split exclude", metadata.ipv6SplitExclude.map(\.rawValue)))
        hostRows = hosts
        receivedRows = received
        overflow = !metadata.overflow.isEmpty
    }
}

struct GatewayChallengeDisplay: Equatable, Sendable {
    struct Option: Equatable, Sendable {
        let index: UInt8
        let displayLabel: GatewayDisplayText
    }

    enum Kind: Equatable, Sendable {
        case text
        case password
        case select([Option])
    }

    struct Field: Equatable, Sendable {
        let name: GatewayAuthFieldName
        let displayLabel: GatewayDisplayText
        let kind: Kind
    }

    let promptID: ChallengePromptID
    let isSecondFactor: Bool
    let message: GatewayDisplayText?
    let banner: GatewayDisplayText?
    let error: GatewayDisplayText?
    let fields: [Field]

    init(_ form: GatewayAuthForm) {
        promptID = form.promptID
        isSecondFactor = form.isSecondFactor
        message = form.message.map { GatewayDisplayText($0, maximumCharacters: GatewayAuthForm.maximumTextBytes) }
        banner = form.banner.map { GatewayDisplayText($0, maximumCharacters: GatewayAuthForm.maximumTextBytes) }
        error = form.errorText.map { GatewayDisplayText($0, maximumCharacters: GatewayAuthForm.maximumTextBytes) }
        fields = form.fields.map { field in
            let kind: Kind
            switch field.kind {
            case .text: kind = .text
            case .password: kind = .password
            case .select(let options):
                kind = .select(options.map {
                    Option(index: $0.index,
                           displayLabel: GatewayDisplayText($0.label, maximumCharacters: GatewayAuthForm.maximumOptionLabelBytes))
                })
            }
            return Field(name: field.name,
                         displayLabel: GatewayDisplayText(field.label, maximumCharacters: GatewayAuthForm.maximumLabelBytes),
                         kind: kind)
        }
    }
}
