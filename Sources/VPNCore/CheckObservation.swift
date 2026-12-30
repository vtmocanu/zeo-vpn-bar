/// Everything a run can have seen. A closed set: nothing a network peer sent is
/// kept except addresses that were parsed.
public enum CheckObservation: Hashable, Sendable {
    // MARK: Opening a connection

    /// The first address that accepted the connection.
    case connected(IPAddressLiteral)
    /// Every address of a complete candidate set refused, this many in all.
    case refused(candidates: Int)
    /// Every candidate was tried and none connected, not all by refusing.
    case notConnected
    /// Some candidate was not tried, so nothing holds for all of them.
    case incomplete

    // MARK: Looking up a name

    /// Never empty.
    case addresses([IPAddressLiteral])
    /// The name exists or may exist, without an address of the asked type.
    case noAddress
    case nameNotFound
    case lookupFailed

    // MARK: Asking a resolver

    /// The answer matched the question, but broke the rules for one.
    case malformedAnswer
    case truncatedAnswer
    /// The resolver answered with an error other than an unknown name.
    case serverFailure
    /// Something arrived, but no answer to this question.
    case noMatchingReply
    /// This Mac was told that the query was refused.
    case queryRefused
    /// The query could not be sent.
    case notSent

    // MARK: Any run

    case timedOut
}

public enum CheckVerdict: Hashable, Sendable {
    case pass
    case failed
}

extension CheckDefinition {
    /// The one address family a resolver is asked for: IPv6 when the expected
    /// prefix is IPv6, otherwise IPv4. Nil when no given resolver is asked.
    public var askedFamily: IPAddressLiteral.Family? {
        if case .resolvedConnect = kind { return .ipv4 }
        guard case .resolverQuery(_, _, let expect) = kind else { return nil }
        if case .addressWithin(let prefix)? = expect { return prefix.address.family }
        return .ipv4
    }

    /// Whether `observation` met the expectation; nil without one.
    public func verdict(for observation: CheckObservation) -> CheckVerdict? {
        switch kind {
        case .tcpConnect(_, let expect), .resolvedConnect(_, _, let expect):
            guard let expect else { return nil }
            switch (expect, observation) {
            case (.connects, .connected), (.isRefused, .refused(candidates: 1...)): return .pass
            default: return .failed
            }
        case .resolverQuery(_, _, let expect), .systemLookup(_, let expect):
            guard let expect else { return nil }
            guard case .addresses(let addresses) = observation else { return .failed }
            switch expect {
            case .anyAddress: return addresses.isEmpty ? .failed : .pass
            case .addressWithin(let prefix): return addresses.contains(where: prefix.contains) ? .pass : .failed
            }
        }
    }
}
