import Foundation

public enum NetworkSpikeLookupName: String, Codable, Sendable { case base, nested, unmatched, short }
public enum NetworkSpikeLookupOutcome: String, Codable, Sendable {
    case firstAnswer, secondAnswer, otherAnswer, noSuchHost, temporaryFailure, serverFailure, negativeAnswer, noAnswer, otherFailure, deadline
}
public struct NetworkSpikeLookupRequest: Codable, Sendable {
    public let owner: NetworkSpikeNonce
    public let query: NetworkSpikeNonce
    public let name: NetworkSpikeLookupName
    public let method: NetworkSpikeMethod
    public init(owner: NetworkSpikeNonce, query: NetworkSpikeNonce, name: NetworkSpikeLookupName, method: NetworkSpikeMethod) throws {
        guard [.getaddrinfo, .dscacheutil, .multiResolver, .bindBypass].contains(method) else { throw NetworkSpikeValidationError.schema }
        self.owner = owner; self.query = query; self.name = name; self.method = method
    }
    public var hostname: String {
        switch name {
        case .short: query.label
        case .base: query.label + ".probe." + owner.label + ".a.test"
        case .nested: query.label + ".probe.lab." + owner.label + ".a.test"
        case .unmatched: query.label + ".unmatched.a.test"
        }
    }
    private enum CodingKeys: String, CodingKey { case owner, query, name, method }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(owner: c.decode(NetworkSpikeNonce.self, forKey: .owner), query: c.decode(NetworkSpikeNonce.self, forKey: .query),
            name: c.decode(NetworkSpikeLookupName.self, forKey: .name), method: c.decode(NetworkSpikeMethod.self, forKey: .method))
    }
}
public struct NetworkSpikeLookupReply: Codable, Sendable {
    public let outcome: NetworkSpikeLookupOutcome
    public init(_ outcome: NetworkSpikeLookupOutcome) { self.outcome = outcome }
}
