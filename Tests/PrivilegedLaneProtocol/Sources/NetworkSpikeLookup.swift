import Foundation

/// `fixture` is measurement 18's fixed route-slice name: one fresh label
/// under the synthetic gateway's pushed domain, answered by it alone.
public enum NetworkSpikeLookupName: String, Codable, Sendable { case base, nested, unmatched, short, fixture, unmatchedRelative }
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
        // The fixture name is asked only through the system APIs measurement 18 grades.
        guard name != .fixture || [.getaddrinfo, .dscacheutil, .multiResolver].contains(method) else {
            throw NetworkSpikeValidationError.schema
        }
        self.owner = owner; self.query = query; self.name = name; self.method = method
    }
    public var hostname: String {
        switch name {
        case .short: query.label
        case .base: query.label + ".probe." + owner.label + ".a.test"
        case .nested: query.label + ".probe.lab." + owner.label + ".a.test"
        case .unmatched, .unmatchedRelative: query.label + ".unmatched.a.test"
        case .fixture: query.label + "." + NetworkSpikeLookupRequest.fixtureDomain
        }
    }
    /// What every API is asked: absolute, so search-domain expansion cannot
    /// produce another name. The wire question carries the same labels. Only
    /// the short and the relative name leave that expansion open.
    public var queryName: String { hostname + ([.short, .unmatchedRelative].contains(name) ? "" : ".") }
    /// The route-slice fixture's pushed domain and its one IPv4 answer.
    public static let fixtureDomain = "a.fixture.test"
    public static let fixtureAnswer = "203.0.113.65"
    /// Only the fixture's exact answer counts as the first answer for this request.
    public var expectsFixtureAnswer: Bool { name == .fixture }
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
