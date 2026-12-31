import Foundation
import VPNCore

/// What the user typed for one check. It becomes a definition only as a whole.
struct CheckForm: Equatable, Sendable {
    enum Subject: CaseIterable, Hashable, Sendable {
        case systemLookup
        case resolver
        case connection
        case website

        var title: String {
            switch self {
            case .systemLookup: return "System lookup"
            case .resolver: return "Ask a resolver"
            case .connection: return "Open a connection"
            case .website: return "Website answers"
            }
        }
    }

    enum LookupChoice: CaseIterable, Hashable, Sendable {
        case anyAddress
        case within
        case none

        var title: String {
            switch self {
            case .anyAddress: return "An address"
            case .within: return "An address in a network"
            case .none: return "No expectation, show the result"
            }
        }
    }

    enum Field: Hashable, Sendable {
        case host
        case port
        case resolver
        case name
        case prefix
        case website
    }

    struct Problem: Error, Equatable, Sendable {
        let field: Field
        let text: String
    }

    static func title(_ expect: CheckDefinition.ConnectExpectation?) -> String {
        switch expect {
        case .connects?: return "Connects"
        case .isRefused?: return "Is refused"
        case nil: return "No expectation, show the result"
        }
    }

    static let websiteBelongsToThisMac = "This check belongs to this Mac, not to a VPN. For a page that only a VPN reaches, it fails while that VPN is off. The network you are on is then asked for the name."

    static func title(_ expect: CheckDefinition.WebsiteExpectation?) -> String {
        switch expect {
        case .successOrRedirect?: return "Success or redirect"
        case .success?: return "Success"
        case nil: return "No expectation, show the result"
        }
    }

    static func title(_ schedule: CheckDefinition.Schedule?) -> String {
        guard let schedule else { return "Only when I ask" }
        return schedule == .one ? "Every minute" : "Every \(schedule.rawValue) minutes"
    }

    static func title(_ timeout: CheckDefinition.Timeout) -> String {
        timeout == .one ? "1 second" : "\(timeout.rawValue) seconds"
    }

    /// This Mac, or the VPN whose tunnel the check uses.
    let scope: CheckDefinition.Scope
    var subject = Subject.connection
    var host = ""
    var port = "443"
    var resolver = ""
    var name = ""
    var website = ""
    var connectExpectation: CheckDefinition.ConnectExpectation? = .connects
    var lookupChoice = LookupChoice.anyAddress
    var websiteExpectation: CheckDefinition.WebsiteExpectation? = .successOrRedirect
    var prefix = ""
    var timeout = CheckDefinition.Timeout.three
    var schedule: CheckDefinition.Schedule?
    var notifiesWhenFailing = false

    /// Whether the option to notify fits what is chosen. Kept while it does
    /// not, but not saved.
    var canNotify: Bool {
        guard schedule != nil else { return false }
        switch subject {
        case .connection: return connectExpectation != nil
        case .website: return websiteExpectation != nil
        case .resolver, .systemLookup: return lookupChoice != .none
        }
    }

    /// What can be kept inside a VPN's tunnel: not a lookup by this Mac, and a
    /// website not yet.
    var subjects: [Subject] { scope == .thisMac ? Subject.allCases : [.resolver, .connection] }

    /// A VPN's check asks for a name only at the resolver it is given.
    var needsResolver: Bool {
        guard scope != .thisMac, subject == .connection else { return false }
        let host = trimmed(host)
        return !host.isEmpty && IPAddressLiteral(rawValue: host) == nil
    }

    /// A new check.
    init(scope: CheckDefinition.Scope = .thisMac, schedule: CheckDefinition.Schedule? = nil) {
        self.scope = scope
        self.schedule = schedule
    }

    init(_ check: CheckDefinition) {
        scope = check.scope
        timeout = check.timeout
        schedule = check.schedule
        notifiesWhenFailing = check.notifiesWhenFailing
        let expect: CheckDefinition.LookupExpectation?
        switch check.kind {
        case .tcpConnect(let endpoint, let expectation):
            subject = .connection
            (host, port) = (endpoint.host, String(endpoint.port))
            connectExpectation = expectation
            return
        case .resolvedConnect(let endpoint, let address, let expectation):
            subject = .connection
            (host, port, resolver) = (endpoint.host, String(endpoint.port), address.rawValue)
            connectExpectation = expectation
            return
        case .resolverQuery(let address, let domain, let expectation):
            subject = .resolver
            (resolver, name, expect) = (address.rawValue, domain.rawValue, expectation)
        case .systemLookup(let domain, let expectation):
            subject = .systemLookup
            (name, expect) = (domain.rawValue, expectation)
        case .website(let site, let expectation):
            subject = .website
            (website, websiteExpectation) = (site.text, expectation)
            return
        }
        switch expect {
        case .anyAddress?: lookupChoice = .anyAddress
        case .addressWithin(let network)?: (lookupChoice, prefix) = (.within, network.rawValue)
        case nil: lookupChoice = .none
        }
    }

    /// The check as typed, as a new version: `id` is the one it replaces.
    func definition(id: CheckID = CheckID()) throws(Problem) -> CheckDefinition {
        do {
            return try CheckDefinition(
                id: id, kind: kind(), timeout: timeout, schedule: schedule, notifiesWhenFailing: notifiesWhenFailing && canNotify, scope: scope
            )
        } catch let error as CheckValidationError {
            throw problem(error)
        } catch {
            throw problem(.invalidHost)
        }
    }

    private func kind() throws -> CheckDefinition.Kind {
        switch subject {
        case .connection where needsResolver:
            let name = try CheckDefinition.name(trimmed(host)).rawValue
            return .resolvedConnect(
                try CheckDefinition.endpoint(host: name, port: trimmed(port)), resolver: try CheckDefinition.resolver(trimmed(resolver)),
                expect: connectExpectation
            )
        case .connection:
            return .tcpConnect(try CheckDefinition.endpoint(host: trimmed(host), port: trimmed(port)), expect: connectExpectation)
        case .resolver:
            return .resolverQuery(
                resolver: try CheckDefinition.resolver(trimmed(resolver)), name: try CheckDefinition.name(trimmed(name)),
                expect: try lookupExpectation()
            )
        case .systemLookup:
            return .systemLookup(name: try CheckDefinition.name(trimmed(name)), expect: try lookupExpectation())
        case .website:
            return .website(try WebsiteAddress(trimmed(website)), expect: websiteExpectation)
        }
    }

    private func lookupExpectation() throws -> CheckDefinition.LookupExpectation? {
        switch lookupChoice {
        case .anyAddress: return .anyAddress
        case .within: return .addressWithin(try CheckDefinition.prefix(trimmed(prefix)))
        case .none: return nil
        }
    }

    private func trimmed(_ text: String) -> String { text.trimmingCharacters(in: .whitespaces) }

    private func problem(_ error: CheckValidationError) -> Problem {
        switch error {
        // The form never saves the option where it does not fit, nor a kind of
        // check that its scope cannot have.
        case .invalidHost, .cannotNotify, .notForScope: return Problem(field: .host, text: "Enter a host name or an IP address.")
        case .invalidPort: return Problem(field: .port, text: "Enter a port from 1 to 65535.")
        case .invalidName: return Problem(field: subject == .connection ? .host : .name, text: "Enter a host name, such as example.org.")
        case .invalidResolver: return Problem(field: .resolver, text: "Enter the resolver's IP address.")
        case .invalidPrefix: return Problem(field: .prefix, text: "Enter a network, such as 198.51.100.0/24.")
        case .invalidWebsite: return Problem(field: .website, text: "Enter the address of a page, such as https://example.org/status.")
        case .websiteHasSignIn: return Problem(field: .website, text: "Leave out the user name and the password. A check does not sign in.")
        case .websiteHasQuery: return Problem(field: .website, text: "Leave out everything from the first ? or #. It can hold a secret, and checks are saved as plain text.")
        case .destinationNotAllowed:
            return Problem(field: subject == .website ? .website : subject == .resolver || needsResolver ? .resolver : .host, text: "A check cannot go to this address. Enter the address of one host.")
        }
    }
}
