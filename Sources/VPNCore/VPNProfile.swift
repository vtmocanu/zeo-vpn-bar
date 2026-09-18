import Foundation

public enum OpenConnectProtocol: String, CaseIterable, Codable, Sendable {
    case anyConnect = "anyconnect"
    case globalProtect = "gp"
}

public enum VPNBackend: Codable, Equatable, Sendable {
    case openConnect(OpenConnectProtocol)
    case openVPN
}

public struct SplitDNSRule: Codable, Equatable, Sendable {
    public var domains: [String]
    public var nameServers: [String]

    public init(domains: [String], nameServers: [String]) {
        self.domains = domains
        self.nameServers = nameServers
    }
}

public struct VPNProfile: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var name: String
    public var host: String
    public var port: Int
    public var backend: VPNBackend
    public var routes: [String]
    public var splitDNS: [SplitDNSRule]

    public init(
        id: UUID = UUID(),
        name: String,
        host: String,
        port: Int,
        backend: VPNBackend,
        routes: [String] = [],
        splitDNS: [SplitDNSRule] = []
    ) {
        self.id = id
        self.name = name
        self.host = host
        self.port = port
        self.backend = backend
        self.routes = routes
        self.splitDNS = splitDNS
    }
}
