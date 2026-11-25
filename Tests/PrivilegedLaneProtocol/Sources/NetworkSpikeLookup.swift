import Foundation

public enum NetworkSpikeLookupName: String, Codable, Sendable { case base, nested, unmatched, short }
public enum NetworkSpikeLookupOutcome: String, Codable, CaseIterable, Sendable {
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
    /// What every API is asked: absolute, so search-domain expansion cannot
    /// produce another name. The wire question carries the same labels.
    public var queryName: String { hostname + (name == .short ? "" : ".") }
    private enum CodingKeys: String, CodingKey { case owner, query, name, method }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(owner: c.decode(NetworkSpikeNonce.self, forKey: .owner), query: c.decode(NetworkSpikeNonce.self, forKey: .query),
            name: c.decode(NetworkSpikeLookupName.self, forKey: .name), method: c.decode(NetworkSpikeMethod.self, forKey: .method))
    }
}
public struct NetworkSpikeLookupReply: Codable, Sendable {
    public let outcome: NetworkSpikeLookupOutcome
    /// The child's own CLOCK_MONOTONIC_RAW microseconds just before and just
    /// after the system API call (measurement 14); absent in older replies.
    public let startMicroseconds: Int64?
    public let endMicroseconds: Int64?
    public init(_ outcome: NetworkSpikeLookupOutcome, startMicroseconds: Int64? = nil, endMicroseconds: Int64? = nil) {
        self.outcome = outcome; self.startMicroseconds = startMicroseconds; self.endMicroseconds = endMicroseconds
    }
}

extension NetworkSpikeMethod {
    /// Reachable adapter outcomes, including the independent harness deadline.
    public var lookupOutcomes: Set<NetworkSpikeLookupOutcome> {
        switch self {
        case .getaddrinfo:
            [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost, .temporaryFailure, .otherFailure, .deadline]
        case .dscacheutil:
            [.firstAnswer, .secondAnswer, .otherAnswer, .noAnswer, .otherFailure, .deadline]
        case .multiResolver:
            Set(NetworkSpikeLookupOutcome.allCases)
        case .bindBypass:
            [.firstAnswer, .secondAnswer, .otherAnswer, .noSuchHost, .temporaryFailure, .noAnswer, .otherFailure, .deadline]
        default: []
        }
    }
}

/// Evidence from one lookup window. Outcomes alone never establish routing.
public struct NetworkSpikeLookupEvidence: Codable, Equatable, Sendable {
    public let method: NetworkSpikeMethod
    public let outcome: NetworkSpikeLookupOutcome
    public let fixtureReceiptCount: UInt32
    public let matchedPhysicalCount: UInt32

    public init(method: NetworkSpikeMethod, outcome: NetworkSpikeLookupOutcome,
                fixtureReceiptCount: UInt32, matchedPhysicalCount: UInt32) throws {
        guard method.lookupOutcomes.contains(outcome) else { throw NetworkSpikeValidationError.schema }
        guard fixtureReceiptCount <= NetworkSpikeCaptureCounts.maximumCount,
              matchedPhysicalCount <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
        self.method = method; self.outcome = outcome
        self.fixtureReceiptCount = fixtureReceiptCount; self.matchedPhysicalCount = matchedPhysicalCount
    }
    private enum CodingKeys: String, CodingKey { case method, outcome, fixtureReceiptCount, matchedPhysicalCount }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(method: c.decode(NetworkSpikeMethod.self, forKey: .method),
            outcome: c.decode(NetworkSpikeLookupOutcome.self, forKey: .outcome),
            fixtureReceiptCount: c.decode(UInt32.self, forKey: .fixtureReceiptCount),
            matchedPhysicalCount: c.decode(UInt32.self, forKey: .matchedPhysicalCount))
    }
}
