import Foundation

public enum NetworkSpikeVariant: String, Codable, CaseIterable, Sendable {
    case physicalControl, withoutServerRoute, writerClosed
    case beforeRemovalScoped, afterRemovalScoped
    case ipv4Host, ipv4Network, ipv6Host, ipv6Network
    case primary, reversed, interfaceOmitted, interfacePresent, seed, repeatCached, moreSpecific, ipv4, ipv6, beforeRemoval, afterRemoval
}
public struct NetworkSpikeCaseRequest: Codable, Equatable, Sendable {
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let uid: UInt32
    public let gid: UInt32
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, uid: UInt32, gid: UInt32) throws {
        guard uid >= 500, !(34_000...34_127).contains(uid), gid != 0,
              NetworkSpikePlan.methods(for: caseID).contains(method) else { throw NetworkSpikeValidationError.schema }
        self.caseID = caseID; self.method = method; self.uid = uid; self.gid = gid
    }
    private enum CodingKeys: String, CodingKey { case caseID, method, uid, gid }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(caseID: c.decode(NetworkSpikeCase.self, forKey: .caseID), method: c.decode(NetworkSpikeMethod.self, forKey: .method),
            uid: c.decode(UInt32.self, forKey: .uid), gid: c.decode(UInt32.self, forKey: .gid))
    }
}
public enum NetworkSpikePlan {
    public static let APIs: [NetworkSpikeMethod] = [.getaddrinfo, .dscacheutil, .multiResolver, .bindBypass]
    public static func methods(for caseID: NetworkSpikeCase) -> [NetworkSpikeMethod] {
        switch caseID {
        case .sameSessionReplacement, .otherSessionReplacement: [.dynamicStore]
        case .normalDetach: [.routingSocket]
        case .helperKill: [.helperKill]
        case .equalLANPrefix: [.fakeLAN]
        case .overridePrimary: [.sourceInspection]
        default: APIs
        }
    }
    public static let online: [NetworkSpikeCase] = [.dnsOnlyOnline, .dnsWithIPv4Online,
        .serverPositive, .serverSilent, .serverFailure, .serverNegative, .serverUnreachable, .udpTruncation,
        .implicitSearch, .emptySearch, .dnsInterfaceScope, .nestedDomains, .equalDomainOrder, .cachedNegative,
        .sameSessionReplacement, .otherSessionReplacement, .normalDetach, .helperKill, .equalLANPrefix]
    public static let offline: [NetworkSpikeCase] = [.dnsOnlyOffline, .dnsWithIPv4Offline]
    public static let defaults: [NetworkSpikeCase] = [.emptyMatchDefault, .unmatchedDefault]
}

public enum NetworkSpikeSelectionPlan {
    /// Nested resolver has worse search and match order, separating specificity.
    public static func nested() throws -> NetworkSpikeDNSConfiguration {
        try .init(server: .second, match: .nested, order: 30_000, matchOrder: 30_000)
    }
    /// SearchOrder stays worse and fixed; only SupplementalMatchOrders varies.
    public static func equal(reversed: Bool) throws -> NetworkSpikeDNSConfiguration {
        try .init(server: .second, order: 30_000, matchOrder: reversed ? 30_000 : 10_000)
    }
}
