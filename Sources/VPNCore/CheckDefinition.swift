import Foundation

/// Names one check for as long as it exists.
public struct CheckID: RawRepresentable, Hashable, Sendable {
    public let rawValue: UUID
    public init(rawValue: UUID = UUID()) { self.rawValue = rawValue }
}

/// Names one saved version of a check. Every save makes a new one, also when
/// it brings back older content, so a result can never pass for another
/// version's.
public struct CheckRevision: RawRepresentable, Hashable, Sendable {
    public let rawValue: UUID
    public init(rawValue: UUID = UUID()) { self.rawValue = rawValue }
}

public enum CheckValidationError: Error, Equatable, Sendable {
    case invalidHost
    case invalidPort
    case invalidName
    case invalidResolver
    case invalidPrefix
    case invalidWebsite
    /// A page's address with a user name or a password in it.
    case websiteHasSignIn
    /// A page's address with a query or a fragment, which can hold a secret.
    case websiteHasQuery
    /// An address no check may be sent to; see ``CheckDestination``.
    case destinationNotAllowed
    /// Only a check with a schedule and an expected result can start failing.
    case cannotNotify
    /// This kind of check cannot be kept inside a VPN's tunnel, or needs one.
    case notForScope
}

/// A test the user defined, for this Mac (PRD #48) or for one VPN (PRD #53):
/// what to try, and optionally the result to expect.
public struct CheckDefinition: Hashable, Sendable {
    public enum Kind: Hashable, Sendable {
        case tcpConnect(VPNEndpoint, expect: ConnectExpectation?)
        /// One question to the resolver at this address, on port 53.
        case resolverQuery(resolver: IPAddressLiteral, name: DNSDomain, expect: LookupExpectation?)
        /// The name, asked of whichever resolver this Mac uses at that moment.
        case systemLookup(name: DNSDomain, expect: LookupExpectation?)
        /// A connection to a name, whose addresses come from the resolver at
        /// this address and from nowhere else. Only for a VPN's checks.
        case resolvedConnect(VPNEndpoint, resolver: IPAddressLiteral, expect: ConnectExpectation?)
        /// One request for a page. Only for this Mac: it is not proven that it
        /// stays inside a tunnel.
        case website(WebsiteAddress, expect: WebsiteExpectation?)

        /// Without an expectation no run passes or fails.
        public var hasExpectation: Bool {
            switch self {
            case .tcpConnect(_, let expect), .resolvedConnect(_, _, let expect): expect != nil
            case .resolverQuery(_, _, let expect), .systemLookup(_, let expect): expect != nil
            case .website(_, let expect): expect != nil
            }
        }
    }

    public enum ConnectExpectation: String, Hashable, Sendable, CaseIterable {
        case connects
        case isRefused
    }

    public enum WebsiteExpectation: String, Hashable, Sendable, CaseIterable {
        /// A status from 200 to 399. A redirect is an answer; it is not followed.
        case successOrRedirect
        /// 200 to 299.
        case success
    }

    public enum LookupExpectation: Hashable, Sendable {
        case anyAddress
        case addressWithin(IPPrefix)
    }

    /// The one deadline of a run, in seconds.
    public enum Timeout: Int, Hashable, Sendable, CaseIterable {
        case one = 1
        case three = 3
        case ten = 10
    }

    /// Minutes between two runs.
    public enum Schedule: Int, Hashable, Sendable, CaseIterable {
        case one = 1
        case five = 5
        case fifteen = 15
        case sixty = 60
    }

    public enum Scope: Hashable, Sendable {
        /// Whatever path this Mac uses at that moment.
        case thisMac
        /// Only this VPN's tunnel.
        case profile(ProfileID)
    }

    public let id: CheckID
    public let revision: CheckRevision
    public let kind: Kind
    public let timeout: Timeout
    /// Nil runs the check only when asked.
    public let schedule: Schedule?
    /// The user wants a notification when this check starts failing.
    public let notifiesWhenFailing: Bool
    public let scope: Scope

    /// Refuses a typed address no check may be sent to, and a name that is an
    /// address. A name's addresses are judged by the same rule when they are
    /// known.
    public init(
        id: CheckID = CheckID(), revision: CheckRevision = CheckRevision(), kind: Kind,
        timeout: Timeout = .three, schedule: Schedule? = nil, notifiesWhenFailing: Bool = false, scope: Scope = .thisMac
    ) throws {
        guard !notifiesWhenFailing || schedule != nil && kind.hasExpectation else { throw CheckValidationError.cannotNotify }
        switch kind {
        case .tcpConnect(let endpoint, _):
            if let address = IPAddressLiteral(rawValue: endpoint.host) {
                guard CheckDestination.isAllowed(address, in: scope) else { throw CheckValidationError.destinationNotAllowed }
            } else if scope != .thisMac {
                // The name would go to this Mac's own resolver.
                throw CheckValidationError.notForScope
            }
        case .resolverQuery(let resolver, let name, _):
            guard CheckDestination.isAllowed(resolver, in: scope) else { throw CheckValidationError.destinationNotAllowed }
            guard try Self.name(name.rawValue) == name else { throw CheckValidationError.invalidName }
        case .systemLookup(let name, _):
            guard scope == .thisMac else { throw CheckValidationError.notForScope }
            guard try Self.name(name.rawValue) == name else { throw CheckValidationError.invalidName }
        case .resolvedConnect(let endpoint, let resolver, _):
            guard scope != .thisMac else { throw CheckValidationError.notForScope }
            guard CheckDestination.isAllowed(resolver, in: scope) else { throw CheckValidationError.destinationNotAllowed }
            guard try Self.name(endpoint.host).rawValue == endpoint.host else { throw CheckValidationError.invalidName }
        case .website(let site, _):
            guard scope == .thisMac else { throw CheckValidationError.notForScope }
            if let address = IPAddressLiteral(rawValue: site.endpoint.host), !CheckDestination.isAllowed(address, in: scope) {
                throw CheckValidationError.destinationNotAllowed
            }
        }
        self.id = id
        self.revision = revision
        self.kind = kind
        self.timeout = timeout
        self.schedule = schedule
        self.notifiesWhenFailing = notifiesWhenFailing
        self.scope = scope
    }

    // MARK: Typed text

    public static func endpoint(host: String, port: String) throws -> VPNEndpoint {
        guard !port.isEmpty, port.utf8.count <= 5, port.utf8.allSatisfy({ (48...57).contains($0) }), let number = Int(port) else {
            throw CheckValidationError.invalidPort
        }
        do {
            return try VPNEndpoint(host: host, port: number)
        } catch VPNEndpointValidationError.invalidPort {
            throw CheckValidationError.invalidPort
        } catch {
            throw CheckValidationError.invalidHost
        }
    }

    /// A host name to look up, by the rules of a server's host name. An
    /// address is not a name.
    public static func name(_ text: String) throws -> DNSDomain {
        guard let host = try? VPNEndpoint(host: text, port: 1).host,
              IPAddressLiteral(rawValue: host) == nil, let name = DNSDomain(rawValue: host)
        else { throw CheckValidationError.invalidName }
        return name
    }

    public static func resolver(_ text: String) throws -> IPAddressLiteral {
        guard let address = IPAddressLiteral(rawValue: text) else { throw CheckValidationError.invalidResolver }
        return address
    }

    public static func prefix(_ text: String) throws -> IPPrefix {
        guard let prefix = IPPrefix(rawValue: text) else { throw CheckValidationError.invalidPrefix }
        return prefix
    }
}

/// Where a check may send traffic: typed addresses and looked-up ones alike.
public enum CheckDestination {
    /// As ``isAllowed(_:)``, and for a VPN's check not this Mac itself, which
    /// is never behind a tunnel.
    public static func isAllowed(_ address: IPAddressLiteral, in scope: CheckDefinition.Scope) -> Bool {
        isAllowed(address) && (scope == .thisMac || !isLoopback(address))
    }

    private static func isLoopback(_ address: IPAddressLiteral) -> Bool {
        let bytes = address.bytes
        if address.family == .ipv4 { return bytes.first == 127 }
        guard bytes.count == 16, bytes[..<10].allSatisfy({ $0 == 0 }) else { return false }
        return bytes[10...] == [0, 0, 0, 0, 0, 1] || bytes[10] == 0xFF && bytes[11] == 0xFF && bytes[12] == 127
    }

    /// One host, reachable without naming an interface. Loopback is allowed. An
    /// IPv4 address written as IPv6 is judged as the IPv4 address it is.
    public static func isAllowed(_ address: IPAddressLiteral) -> Bool {
        let bytes = address.bytes
        switch address.family {
        case .ipv4:
            return isAllowed(ipv4: bytes)
        case .ipv6:
            guard bytes.count == 16 else { return false }
            if bytes[..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF {
                return isAllowed(ipv4: Array(bytes[12...]))
            }
            if bytes[..<12].allSatisfy({ $0 == 0 }) {
                // Unspecified and the retired IPv4-compatible form; only ::1 is a host.
                return bytes[12...] == [0, 0, 0, 1]
            }
            let isMulticast = bytes[0] == 0xFF
            let isLinkLocal = bytes[0] == 0xFE && bytes[1] & 0xC0 == 0x80
            return !isMulticast && !isLinkLocal
        }
    }

    /// Not "this network", multicast, reserved or limited broadcast.
    private static func isAllowed(ipv4 bytes: [UInt8]) -> Bool {
        bytes.count == 4 && bytes[0] != 0 && bytes[0] < 224
    }
}

extension IPAddressLiteral {
    /// From network byte order: 4 bytes for IPv4, 16 for IPv6.
    public init?(bytes: [UInt8]) {
        guard bytes.count == 4 || bytes.count == 16,
              let text = AddressText.format(bytes, family: bytes.count == 4 ? AF_INET : AF_INET6)
        else { return nil }
        self.init(rawValue: text)
    }
}

extension IPPrefix {
    /// False for an address of the other family.
    public func contains(_ candidate: IPAddressLiteral) -> Bool {
        guard candidate.family == address.family else { return false }
        let (network, bytes) = (address.bytes, candidate.bytes)
        let (whole, rest) = (Int(length) / 8, length % 8)
        guard network[..<whole] == bytes[..<whole] else { return false }
        return rest == 0 || (network[whole] ^ bytes[whole]) >> (8 - rest) == 0
    }
}
