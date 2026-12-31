import Foundation
import LocalChecks
import ProfileStore
import VPNCore

/// A check in words: what it tries, what it expects, and where it sends
/// traffic. All of it comes from the definition.
struct CheckDisplay: Equatable, Sendable {
    /// The empty Checks page, with the schedule a new check starts with.
    static func noChecks(newCheckSchedule schedule: CheckDefinition.Schedule?) -> String {
        guard let schedule else { return "No checks of this Mac yet. A new check runs only when you ask, unless you give it a schedule." }
        return "No checks of this Mac yet. A new check runs \(CheckForm.title(schedule).lowercased()), unless you choose something else."
    }

    let title: String
    let expectation: String
    /// Shown before saving and before a run.
    let egress: String

    init(_ check: CheckDefinition) {
        let seconds = check.timeout.rawValue
        let thisMacEgress: String
        switch check.kind {
        case .tcpConnect(let endpoint, let expect):
            let address = IPAddressLiteral(rawValue: endpoint.host)
            title = "Connect to " + (address?.family == .ipv6 ? "[\(endpoint.host)]" : endpoint.host) + ":\(endpoint.port)"
            expectation = Self.text(expect, seconds)
            thisMacEgress = address == nil
                ? "The name is looked up with this Mac's normal resolver, then a connection is opened from this Mac's current network. Nothing is sent over it."
                : "A connection is opened from this Mac's current network. Nothing is sent over it."
        case .resolverQuery(let resolver, let name, let expect):
            title = "Ask \(resolver.rawValue) for \(name.rawValue)"
            expectation = Self.text(expect)
            thisMacEgress = "The name is sent unencrypted to \(resolver.rawValue), port 53, from this Mac's current network. Only \(Self.family(check)) addresses are asked for."
        case .systemLookup(let name, let expect):
            title = "Look up \(name.rawValue)"
            expectation = Self.text(expect)
            thisMacEgress = "The name is sent to whichever resolver this Mac uses at that moment."
        case .resolvedConnect(let endpoint, let resolver, let expect):
            title = "Connect to \(endpoint.host):\(endpoint.port), asked of \(resolver.rawValue)"
            expectation = Self.text(expect, seconds)
            thisMacEgress = Self.tunnelEgress
        case .website(let site, let expect):
            title = "Ask for " + site.text
            expectation = switch expect {
            case .successOrRedirect?: "Expect success or a redirect within \(seconds) s"
            case .success?: "Expect success within \(seconds) s"
            case nil: Self.noExpectation
            }
            let isName = IPAddressLiteral(rawValue: site.endpoint.host) == nil
            thisMacEgress = (isName ? "The name is looked up with this Mac's normal resolver, then the page" : "The page")
                + " is asked for the way this Mac uses at that moment, without a proxy."
                + (site.isEncrypted ? "" : " The request is not encrypted.")
                + " If that fails, macOS may contact a proxy that is set on this Mac, which then learns the server but not the page."
        }
        let sendsName = if case .tcpConnect = check.kind { false } else { true }
        let runs = check.schedule.map { " It runs \(CheckForm.title($0).lowercased()) while the app is open, also when this Mac is on another network." }
        egress = check.scope == .thisMac ? thisMacEgress + (runs ?? "") : Self.tunnelEgress + (sendsName ? Self.tunnelName : "")
    }

    static let tunnelEgress = "Sent only through this VPN's tunnel. Skipped when the VPN is not connected."

    static let tunnelName = " The name in it is sent unencrypted, so this VPN's network can read it."

    private static func text(_ expect: CheckDefinition.ConnectExpectation?, _ seconds: Int) -> String {
        switch expect {
        case .connects?: return "Expect a connection within \(seconds) s"
        case .isRefused?: return "Expect a refusal within \(seconds) s"
        case nil: return noExpectation
        }
    }

    static let noExpectation = "No expectation, shows the result"

    static func family(_ check: CheckDefinition) -> String { check.askedFamily == .ipv6 ? "IPv6" : "IPv4" }

    private static func text(_ expect: CheckDefinition.LookupExpectation?) -> String {
        switch expect {
        case .anyAddress?: return "Expect an address"
        case .addressWithin(let prefix)?: return "Expect an address in \(prefix.rawValue)"
        case nil: return noExpectation
        }
    }
}

extension CheckSkip {
    /// `vpnName` is nil for a VPN that is not listed any more.
    func text(_ vpnName: (ProfileID) -> String? = { _ in nil }) -> String {
        switch self {
        case .notConnected: return "Skipped: this VPN is not connected"
        case .notReady: return "Skipped: this VPN's tunnel is not ready"
        case .noRoutesInThisBuild: return "Skipped: this version of the app sends no traffic through a VPN"
        case .noRoute: return "Skipped: this VPN has no route to the address"
        case .localNetwork: return "Skipped: an address of this check is in a local network that this VPN leaves out, so other programs may not reach it through the VPN"
        case .routedElsewhere(let other):
            guard let name = other.flatMap(vpnName) else {
                return "Skipped: other programs do not reach an address of this check through this VPN. Your local network, another VPN or another program has the way there"
            }
            return "Skipped: other programs reach an address of this check through “\(name)”, not through this VPN"
        case .routeUnknown: return "Skipped: macOS did not say which way other programs would take to an address of this check"
        case .ipv6: return "Skipped: IPv6 addresses cannot be checked through a VPN yet"
        }
    }
}

/// The result of one run in words, built from a closed set of outcomes. It
/// says what was seen and never why, unless the outcome itself says so.
struct CheckResultDisplay: Equatable, Sendable {
    enum Mark: Equatable, Sendable {
        case pass
        case failed
        /// The check expects nothing.
        case observed
    }

    static let maximumAddresses = 4

    let mark: Mark
    let text: String
    /// What the outcome leaves open.
    let detail: String?

    init(_ check: CheckDefinition, observation: CheckObservation, elapsed: Duration) {
        switch check.verdict(for: observation) {
        case .pass?: mark = .pass
        case .failed?: mark = .failed
        case nil: mark = .observed
        }
        let time = " · " + Self.text(elapsed)
        let isOwn = check.scope == .thisMac
        var detail: String?
        switch observation {
        case .connected(let address):
            text = "Connected to \(address.rawValue)" + (isOwn ? "" : " through this VPN") + time
        case .refused(let candidates):
            text = (candidates == 1 ? "Refused" : "Refused by all \(candidates) addresses returned during this check") + time
        case .notConnected:
            text = "Could not connect" + time
            detail = !isOwn ? "This check could not connect through this VPN." : "The host may be unreachable, or macOS may not allow this app on the local network. The two cannot be told apart here."
        case .incomplete:
            text = "Incomplete" + time
            detail = "Not every address of the name could be found or tried."
        case .addresses(let addresses):
            text = Self.text(addresses, for: check) + time
        case .noAddress:
            if check.askedFamily == nil {
                text = "No address returned" + time
            } else {
                text = "No \(CheckDisplay.family(check)) address returned" + time
                detail = "Only \(CheckDisplay.family(check)) addresses were asked for. The name may have others."
            }
        case .nameNotFound:
            text = "The resolver says that the name does not exist" + time
        case .lookupFailed:
            text = "The lookup failed" + time
        case .malformedAnswer:
            text = "Malformed answer" + time
        case .truncatedAnswer:
            text = "Truncated answer" + time
            detail = "The answer did not fit and is not asked for again another way."
        case .serverFailure:
            text = "The resolver answered with an error" + time
        case .noMatchingReply:
            text = "No matching reply" + time
            detail = "Something arrived, but no answer to this question."
        case .queryRefused:
            text = "UDP query refused" + time
        case .notSent:
            text = "The query could not be sent"
            detail = "The resolver may be unreachable, or macOS may not allow this app on the local network. The two cannot be told apart here."
        case .answered(let status, let redirect):
            text = "Answered with status \(status)" + Self.words(status, redirect) + time
        case .certificateNotTrusted:
            text = "The server's certificate is not trusted" + time
            detail = "It may have expired, be for another name, or come without the certificate of its issuer, which a browser would fetch. The page was not asked for."
        case .encryptionFailed:
            text = "No encrypted connection" + time
            detail = "The server may not use encryption on this port, or only an old version of it."
        case .noResponse:
            text = "The server ended the connection without an answer" + time
        case .invalidResponse:
            text = "Not a valid answer" + time
            detail = "What the server sent is not the beginning of a web page's answer."
        case .timedOut:
            text = "Timed out after \(check.timeout.rawValue) s"
        }
        self.detail = detail
    }

    private static func words(_ status: Int, _ redirect: CheckObservation.Redirect?) -> String {
        switch (redirect, status) {
        case (.host(let host)?, _): return ", a redirect to \(host) that was not followed"
        case (.unnamed?, _): return ", a redirect that was not followed"
        case (nil, 401): return ", the page needs a sign-in"
        case (nil, 403): return ", the page is not allowed"
        case (nil, 404): return ", the page was not found"
        case (nil, 500...): return ", a server error"
        default: return ""
        }
    }

    /// At most four, with one that met the expectation first.
    private static func text(_ addresses: [IPAddressLiteral], for check: CheckDefinition) -> String {
        var shown = addresses
        if let prefix = expectedPrefix(check), let index = shown.firstIndex(where: prefix.contains) {
            shown.insert(shown.remove(at: index), at: 0)
        }
        let rest = shown.count - maximumAddresses
        return shown.prefix(maximumAddresses).map(\.rawValue).joined(separator: ", ") + (rest > 0 ? " and \(rest) more" : "")
    }

    private static func expectedPrefix(_ check: CheckDefinition) -> IPPrefix? {
        switch check.kind {
        case .resolverQuery(_, _, .addressWithin(let prefix)?), .systemLookup(_, .addressWithin(let prefix)?): return prefix
        default: return nil
        }
    }

    /// Whole milliseconds below a second, then tenths of a second.
    private static func text(_ elapsed: Duration) -> String {
        let milliseconds = max(0, elapsed / .milliseconds(1))
        if milliseconds < 1 { return "under 1 ms" }
        if milliseconds < 1000 { return "\(Int(milliseconds)) ms" }
        let tenths = Int(milliseconds / 100)
        return "\(tenths / 10).\(tenths % 10) s"
    }
}

/// One row of the Checks page.
struct CheckRowDisplay: Equatable, Sendable {
    let title: String
    let expectation: String
    /// Nil while there is no result.
    let mark: CheckResultDisplay.Mark?
    /// The check of a VPN did not run, which is no result.
    let isSkipped: Bool
    let result: String
    let detail: String?
    /// The schedule and the last run.
    let timing: String

    @MainActor
    init(_ check: CheckDefinition, in model: ChecksModel, now: Date) {
        self.init(check, last: model.lastRuns[check.id], isRunning: model.isRunning(check), skip: model.skip(of: check), vpnName: { model.vpnName($0) }, now: now)
    }

    @MainActor
    init(
        _ check: CheckDefinition, last: ChecksModel.LastRun?, isRunning: Bool, skip: CheckSkip? = nil,
        vpnName: (ProfileID) -> String? = { _ in nil }, now: Date
    ) {
        let display = CheckDisplay(check)
        (title, expectation) = (display.title, display.expectation)
        let shown = last.map { CheckResultDisplay(check, observation: $0.result.observation, elapsed: $0.result.elapsed) }
        mark = isRunning ? nil : shown?.mark
        detail = isRunning ? nil : shown?.detail
        isSkipped = !isRunning && skip != nil
        result = isRunning ? "Running…" : skip?.text(vpnName) ?? shown.map(Self.verdict) ?? "Not run yet"
        timing = CheckForm.title(check.schedule) + (last.map { " · Last run " + Self.age(now.timeIntervalSince($0.result.ended)) } ?? "")
    }

    /// The outcome with its verdict in words, because the mark is only a sign.
    static func verdict(_ result: CheckResultDisplay) -> String {
        switch result.mark {
        case .pass: return "Pass: " + result.text
        case .failed: return "Failed: " + result.text
        case .observed: return result.text
        }
    }

    static func age(_ seconds: TimeInterval) -> String {
        let minutes = Int(max(0, seconds) / 60)
        if minutes < 1 { return "less than a minute ago" }
        if minutes < 60 { return "\(minutes) min ago" }
        return "\(minutes / 60) h ago"
    }
}

/// How many checks passed, failed and were skipped: the line above the lists,
/// and the result of one VPN's checks or of this Mac's.
struct ChecksSummary: Equatable, Sendable {
    /// Nil while there is nothing to count.
    let text: String?

    /// The checks of `hidden` have no row, so they are not counted either.
    @MainActor
    init(_ model: ChecksModel, scope: CheckDefinition.Scope? = nil, without hidden: Set<ProfileID> = []) {
        let checks = (scope.map { model.checks(of: $0) } ?? model.checks).filter { check in !hidden.contains { $0 == check.scope.profile } }
        let verdicts = checks.compactMap { model.lastRuns[$0.id]?.result.verdict }
        self.init(
            passed: verdicts.count { $0 == .pass }, failed: verdicts.count { $0 == .failed },
            skipped: checks.count { model.skip(of: $0) != nil }
        )
    }

    init(passed: Int, failed: Int, skipped: Int) {
        let counts = [(passed, "passed"), (failed, "failed"), (skipped, "skipped")].filter { $0.0 > 0 }.map { "\($0.0) \($0.1)" }
        text = counts.isEmpty ? nil : counts.joined(separator: ", ")
    }
}

/// The Checks entry in the sidebar: the last results, in numbers.
struct ChecksSidebarDisplay: Equatable, Sendable {
    let text: String
    /// A check failed, or the saved checks cannot be used.
    let showsMark: Bool

    @MainActor
    init(_ model: ChecksModel) {
        self.init(state: model.state, verdicts: model.lastRuns.values.compactMap(\.result.verdict))
    }

    init(state: CheckStore.State?, verdicts: [CheckVerdict]) {
        switch state {
        case nil:
            (text, showsMark) = ("", false)
        case .unreadable?, .blocked?, .newerVersion?:
            (text, showsMark) = ("Not available", true)
        case .ready(let checks, let newer)?:
            let saved = checks.count + newer.count
            let passed = verdicts.count { $0 == .pass }, failed = verdicts.count { $0 == .failed }
            let counts = [passed > 0 ? "\(passed) passed" : nil, failed > 0 ? "\(failed) failed" : nil].compactMap(\.self)
            text = !counts.isEmpty ? counts.joined(separator: ", ") : saved == 0 ? "None yet" : "\(saved) saved"
            showsMark = failed > 0
        }
    }
}
