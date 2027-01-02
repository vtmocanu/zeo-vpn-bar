import Foundation
import PrivilegedIPC
import VPNCore

/// The `engine.status` `network` object on route-slice sessions. Exact keys;
/// every count bounded; unknown tokens refused.
public enum EngineNetworkReportCodec {
    static let keys: Set<String> = [
        "addedDomains", "addedRoutes", "dns", "dnsDomainsNotApplied", "dnsServersNotApplied", "failure", "installedRouteCount", "internet", "leftOutRoutes", "ownDNSServers", "protectionRouteCount",
        "requestedReconnects", "retainedProtectionCount", "reusedHostRouteCount", "skipped", "skippedOverflow",
        "usesGatewayNames", "usesGatewayRoutes",
    ]

    public static func payload(_ report: EngineNetworkReport) -> JSONValue {
        .object([
            "addedDomains": .array(report.addedDomains.map { .string($0.rawValue) }),
            "addedRoutes": .array(report.addedRoutes.map { .string($0.rawValue) }),
            "dns": report.dns.map {
                dnsPayload($0, plan: report.dnsPlan, skippedDomains: report.dnsSkippedDomains, diagnosis: report.dnsDiagnosis,
                           hold: report.dnsHold, proposal: report.dnsProposal, changed: report.dnsChangedSinceConnect,
                           starting: report.dnsStarting, lastStart: report.dnsLastStart)
            } ?? .null,
            "dnsDomainsNotApplied": CodecScalars.numberToken(report.dnsDomainsNotApplied),
            "dnsServersNotApplied": CodecScalars.numberToken(report.dnsServersNotApplied),
            "failure": report.failure.map { .string($0.rawValue) } ?? .null,
            "installedRouteCount": CodecScalars.numberToken(report.installedRouteCount),
            "internet": EngineInternetReportCodec.payload(report.internet),
            "leftOutRoutes": .array(report.leftOutRoutes.map { .string($0.rawValue) }),
            "ownDNSServers": .array(report.ownDNSServers.map { .string($0.rawValue) }),
            "protectionRouteCount": CodecScalars.numberToken(report.protectionRouteCount),
            "requestedReconnects": CodecScalars.numberToken(report.requestedReconnects),
            "retainedProtectionCount": CodecScalars.numberToken(report.retainedProtectionCount),
            "reusedHostRouteCount": CodecScalars.numberToken(report.reusedHostRouteCount),
            "skipped": .array(report.skipped.map(skippedPayload)),
            "skippedOverflow": CodecScalars.numberToken(report.skippedOverflow),
            "usesGatewayNames": .bool(report.usesGatewayNames),
            "usesGatewayRoutes": .bool(report.usesGatewayRoutes),
        ])
    }

    public static func decode(_ value: JSONValue) -> EngineNetworkReport? {
        guard value.objectKeys == keys,
              let installed = count(value, "installedRouteCount"), let protections = count(value, "protectionRouteCount"),
              let reused = count(value, "reusedHostRouteCount"), let retained = count(value, "retainedProtectionCount"),
              let overflow = overflow(value), let servers = count(value, "dnsServersNotApplied"),
              let domains = count(value, "dnsDomainsNotApplied"), let reconnects = count(value, "requestedReconnects"),
              case .array(let rawSkipped)? = value.member("skipped"), rawSkipped.count <= EngineNetworkReport.maximumSkipped,
              case .array(let rawLeftOut)? = value.member("leftOutRoutes"), rawLeftOut.count <= NetworkPolicy.maximumExcludedRoutes,
              case .array(let rawAdded)? = value.member("addedRoutes"), rawAdded.count <= NetworkPolicy.maximumIncludedRoutes,
              case .array(let rawNames)? = value.member("addedDomains"), rawNames.count <= NetworkPolicy.maximumExtraDomains,
              case .array(let rawServers)? = value.member("ownDNSServers"), rawServers.count <= NetworkPolicy.maximumDNSServers,
              let failureValue = value.member("failure"), let dnsValue = value.member("dns"),
              let internet = value.member("internet").flatMap(EngineInternetReportCodec.decode),
              case .bool(let usesNames)? = value.member("usesGatewayNames"), case .bool(let usesRoutes)? = value.member("usesGatewayRoutes")
        else { return nil }
        let dns: EngineNetworkReport.DNSState?, dnsPlan: EngineNetworkReport.DNSPlan?
        var dnsSkippedDomains: [EngineNetworkReport.SkippedDNSDomain] = []
        var dnsDiagnosis: EngineNetworkReport.DNSDiagnosis?, dnsHold: EngineNetworkReport.DNSHold?, dnsProposal: DNSProposalDigest?
        var dnsChanged = false, dnsStarting: DNSProposalDigest?, dnsLastStart: EngineNetworkReport.DNSLastStart?
        switch dnsValue {
        case .null: dns = nil; dnsPlan = nil
        default:
            guard let decoded = decodeDNS(dnsValue) else { return nil }
            (dns, dnsPlan, dnsSkippedDomains, dnsDiagnosis) = (decoded.state, decoded.plan, decoded.skippedDomains, decoded.diagnosis)
            switch dnsValue.member("hold") {
            case .null?: break
            case let value?:
                guard let hold = CodecScalars.string(from: value).flatMap(EngineNetworkReport.DNSHold.init(rawValue:)) else { return nil }
                dnsHold = hold
            case nil: return nil
            }
            guard case .bool(let changed)? = dnsValue.member("changedSinceConnect") else { return nil }
            dnsChanged = changed
            switch dnsValue.member("proposal") {
            case .null?: break
            case let value?:
                guard let digest = CodecScalars.string(from: value).flatMap(DNSProposalDigest.init(rawValue:)) else { return nil }
                dnsProposal = digest
            case nil: return nil
            }
            switch dnsValue.member("starting") {
            case .null?: break
            case let value?:
                guard let digest = CodecScalars.string(from: value).flatMap(DNSProposalDigest.init(rawValue:)) else { return nil }
                dnsStarting = digest
            case nil: return nil
            }
            switch dnsValue.member("lastStart") {
            case .null?: break
            case let value?:
                guard let last = decodeLastStart(value) else { return nil }
                dnsLastStart = last
            case nil: return nil
            }
        }
        let failure: EngineNetworkReport.Failure?
        switch failureValue {
        case .null: failure = nil
        default:
            guard let token = CodecScalars.string(from: failureValue), let parsed = EngineNetworkReport.Failure(rawValue: token) else { return nil }
            failure = parsed
        }
        var skipped: [EngineNetworkReport.Skipped] = []
        for raw in rawSkipped {
            guard let entry = skippedEntry(raw) else { return nil }
            skipped.append(entry)
        }
        let leftOut = rawLeftOut.compactMap { CodecScalars.string(from: $0).flatMap(IPPrefix.init(rawValue:)) }
        let added = rawAdded.compactMap { CodecScalars.string(from: $0).flatMap(IPPrefix.init(rawValue:)) }
        let names = rawNames.compactMap { CodecScalars.string(from: $0).flatMap(DNSDomain.init(rawValue:)) }
        let ownServers = rawServers.compactMap { CodecScalars.string(from: $0).flatMap(IPAddressLiteral.init(rawValue:)) }
        guard leftOut.count == rawLeftOut.count, added.count == rawAdded.count, names.count == rawNames.count,
              ownServers.count == rawServers.count else { return nil }
        return try? EngineNetworkReport(installedRouteCount: installed, protectionRouteCount: protections, reusedHostRouteCount: reused,
                                        retainedProtectionCount: retained, skipped: skipped, skippedOverflow: overflow,
                                        dnsServersNotApplied: servers, dnsDomainsNotApplied: domains, failure: failure, dns: dns,
                                        dnsPlan: dnsPlan, dnsSkippedDomains: dnsSkippedDomains, dnsDiagnosis: dnsDiagnosis, dnsHold: dnsHold, dnsProposal: dnsProposal, dnsChangedSinceConnect: dnsChanged,
                                        dnsStarting: dnsStarting, dnsLastStart: dnsLastStart,
                                        leftOutRoutes: leftOut, addedRoutes: added, addedDomains: names, ownDNSServers: ownServers,
                                        usesGatewayNames: usesNames, usesGatewayRoutes: usesRoutes,
                                        requestedReconnects: reconnects, internet: internet)
    }

    /// `owner` is present exactly for `ownedByOtherProfile`, as a canonical
    /// profile ID.
    private static func skippedPayload(_ skipped: EngineNetworkReport.Skipped) -> JSONValue {
        var members: [String: JSONValue] = ["prefix": .string(skipped.prefix.rawValue), "reason": .string(skipped.reason.rawValue)]
        if let owner = skipped.owner { members["owner"] = .string(owner.rawValue) }
        return .object(members)
    }

    private static func skippedEntry(_ raw: JSONValue) -> EngineNetworkReport.Skipped? {
        guard let prefixText = raw.member("prefix").flatMap(CodecScalars.string(from:)),
              let prefix = IPPrefix(rawValue: prefixText), prefix.rawValue == prefixText,
              let reason = raw.member("reason").flatMap(CodecScalars.string(from:)).flatMap(EngineNetworkReport.SkipReason.init(rawValue:))
        else { return nil }
        guard reason == .ownedByOtherProfile else { return raw.objectKeys == ["prefix", "reason"] ? .init(prefix: prefix, reason: reason) : nil }
        guard raw.objectKeys == ["owner", "prefix", "reason"], let ownerText = raw.member("owner").flatMap(CodecScalars.string(from:)),
              let owner = ProfileID(rawValue: ownerText), owner.rawValue == ownerText else { return nil }
        return .owned(prefix, by: owner)
    }

    /// `dns` is `{state, plan, skippedDomains, diagnosis, hold, proposal,
    /// changedSinceConnect, starting, lastStart}`;
    /// `hold` is null or a reason; `proposal` and `starting` are null or a digest; `lastStart` is null or
    /// `{digest, hold, outcome}`, its `hold` null unless the outcome is `held`; `plan` is null or
    /// `{servers, matchDomainCount, firstMatchDomain, skippedServers}`, the
    /// first domain null when unknown; `diagnosis` is null or
    /// `{failure, added, gradedPolls, evidenceMisses, ungradedPolls,
    /// lastPollReasons}`, where `lastPollReasons` is null before any graded
    /// poll and empty when the last one passed. Literals and domains must be
    /// canonical; the report's own checks then apply.
    private static func dnsPayload(_ state: EngineNetworkReport.DNSState, plan: EngineNetworkReport.DNSPlan?,
                                   skippedDomains: [EngineNetworkReport.SkippedDNSDomain],
                                   diagnosis: EngineNetworkReport.DNSDiagnosis?, hold: EngineNetworkReport.DNSHold?, proposal: DNSProposalDigest?, changed: Bool,
                                   starting: DNSProposalDigest?, lastStart: EngineNetworkReport.DNSLastStart?) -> JSONValue {
        .object([
            "changedSinceConnect": .bool(changed),
            "diagnosis": diagnosis.map(diagnosisPayload) ?? .null,
            "hold": hold.map { .string($0.rawValue) } ?? .null,
            "lastStart": lastStart.map(lastStartPayload) ?? .null,
            "proposal": proposal.map { .string($0.rawValue) } ?? .null,
            "starting": starting.map { .string($0.rawValue) } ?? .null,
            "state": .string(state.rawValue),
            "plan": plan.map { plan in
                .object([
                    "servers": .array(plan.servers.map { .string($0.rawValue) }),
                    "matchDomainCount": CodecScalars.numberToken(UInt16(plan.matchDomainCount)),
                    "firstMatchDomain": plan.firstMatchDomain.map { .string($0.rawValue) } ?? .null,
                    "skippedServers": .array(plan.skippedServers.map {
                        .object(["server": .string($0.server.rawValue), "reason": .string($0.reason.rawValue)])
                    }),
                ])
            } ?? .null,
            "skippedDomains": .array(skippedDomains.map {
                .object(["domain": .string($0.domain.rawValue), "reason": .string($0.reason.rawValue)])
            }),
        ])
    }

    private static func lastStartPayload(_ last: EngineNetworkReport.DNSLastStart) -> JSONValue {
        var hold = JSONValue.null
        let outcome: String
        switch last.end {
        case .configured: outcome = "configured"
        case .failed: outcome = "failed"
        case .held(let reason):
            outcome = "held"
            if let reason { hold = .string(reason.rawValue) }
        }
        return .object(["digest": .string(last.digest.rawValue), "hold": hold, "outcome": .string(outcome)])
    }

    private static func decodeLastStart(_ value: JSONValue) -> EngineNetworkReport.DNSLastStart? {
        guard value.objectKeys == ["digest", "hold", "outcome"],
              let digest = value.member("digest").flatMap(CodecScalars.string(from:)).flatMap(DNSProposalDigest.init(rawValue:)),
              let outcome = value.member("outcome").flatMap(CodecScalars.string(from:)), let holdValue = value.member("hold")
        else { return nil }
        let hold: EngineNetworkReport.DNSHold?
        switch holdValue {
        case .null: hold = nil
        default:
            guard let parsed = CodecScalars.string(from: holdValue).flatMap(EngineNetworkReport.DNSHold.init(rawValue:)) else { return nil }
            hold = parsed
        }
        switch (outcome, hold) {
        case ("configured", nil): return .init(digest: digest, end: .configured)
        case ("failed", nil): return .init(digest: digest, end: .failed)
        case ("held", _): return .init(digest: digest, end: .held(hold))
        default: return nil
        }
    }

    private static func diagnosisPayload(_ diagnosis: EngineNetworkReport.DNSDiagnosis) -> JSONValue {
        let reasons: JSONValue = switch diagnosis.lastPoll {
        case .none: .null
        case .passed: .array([])
        case .failed(let reasons): .array(reasons.map { .string($0.rawValue) })
        }
        return .object([
            "added": .bool(diagnosis.added),
            "evidenceMisses": CodecScalars.numberToken(diagnosis.evidenceMisses),
            "failure": diagnosis.failure.map { .string($0.rawValue) } ?? .null,
            "gradedPolls": CodecScalars.numberToken(diagnosis.gradedPolls),
            "lastPollReasons": reasons,
            "ungradedPolls": CodecScalars.numberToken(diagnosis.ungradedPolls),
        ])
    }

    private static func decodeDiagnosis(_ value: JSONValue) -> EngineNetworkReport.DNSDiagnosis? {
        guard value.objectKeys == ["added", "evidenceMisses", "failure", "gradedPolls", "lastPollReasons", "ungradedPolls"],
              case .bool(let added)? = value.member("added"),
              let graded = count(value, "gradedPolls"), let misses = count(value, "evidenceMisses"),
              let ungraded = count(value, "ungradedPolls"),
              let failureValue = value.member("failure"), let reasonsValue = value.member("lastPollReasons")
        else { return nil }
        let failure: EngineNetworkReport.DNSDiagnosis.Failure?
        switch failureValue {
        case .null: failure = nil
        default:
            guard let parsed = CodecScalars.string(from: failureValue).flatMap(EngineNetworkReport.DNSDiagnosis.Failure.init(rawValue:))
            else { return nil }
            failure = parsed
        }
        let lastPoll: EngineNetworkReport.DNSDiagnosis.LastPoll
        switch reasonsValue {
        case .null: lastPoll = .none
        case .array(let raw) where raw.isEmpty: lastPoll = .passed
        case .array(let raw) where raw.count <= EngineNetworkReport.DNSDiagnosis.ReadinessReason.allCases.count:
            var reasons: [EngineNetworkReport.DNSDiagnosis.ReadinessReason] = []
            for item in raw {
                guard let reason = CodecScalars.string(from: item).flatMap(EngineNetworkReport.DNSDiagnosis.ReadinessReason.init(rawValue:))
                else { return nil }
                reasons.append(reason)
            }
            lastPoll = .failed(reasons)
        default: return nil
        }
        return try? EngineNetworkReport.DNSDiagnosis(failure: failure, added: added, gradedPolls: graded, evidenceMisses: misses,
                                                     ungradedPolls: ungraded, lastPoll: lastPoll)
    }

    private static func decodeDNS(_ value: JSONValue) -> (state: EngineNetworkReport.DNSState, plan: EngineNetworkReport.DNSPlan?,
                                                          skippedDomains: [EngineNetworkReport.SkippedDNSDomain],
                                                          diagnosis: EngineNetworkReport.DNSDiagnosis?)? {
        guard value.objectKeys == ["changedSinceConnect", "diagnosis", "hold", "lastStart", "plan", "proposal", "skippedDomains", "starting", "state"],
              let state = value.member("state").flatMap(CodecScalars.string(from:)).flatMap(EngineNetworkReport.DNSState.init(rawValue:)),
              let planValue = value.member("plan"),
              case .array(let rawDomains)? = value.member("skippedDomains"), rawDomains.count <= EngineNetworkReport.maximumDNSDomains,
              let diagnosisValue = value.member("diagnosis")
        else { return nil }
        let diagnosis: EngineNetworkReport.DNSDiagnosis?
        switch diagnosisValue {
        case .null: diagnosis = nil
        default:
            guard let decoded = decodeDiagnosis(diagnosisValue) else { return nil }
            diagnosis = decoded
        }
        var domains: [EngineNetworkReport.SkippedDNSDomain] = []
        for raw in rawDomains {
            guard raw.objectKeys == ["domain", "reason"], let domain = raw.member("domain").flatMap(canonicalDomain),
                  let reason = raw.member("reason").flatMap(CodecScalars.string(from:))
                      .flatMap(EngineNetworkReport.DNSDomainSkipReason.init(rawValue:))
            else { return nil }
            domains.append(.init(domain: domain, reason: reason))
        }
        switch planValue {
        case .null: return (state, nil, domains, diagnosis)
        default:
            guard planValue.objectKeys == ["firstMatchDomain", "matchDomainCount", "servers", "skippedServers"],
                  case .array(let rawServers)? = planValue.member("servers"), rawServers.count <= EngineNetworkMetadata.maximumDNSServers,
                  case .array(let rawSkipped)? = planValue.member("skippedServers"),
                  rawSkipped.count <= EngineNetworkMetadata.maximumDNSServers,
                  let matchCount = count(planValue, "matchDomainCount"), let firstValue = planValue.member("firstMatchDomain")
            else { return nil }
            let first: DNSDomain?
            switch firstValue {
            case .null: first = nil
            default:
                guard let domain = canonicalDomain(firstValue) else { return nil }
                first = domain
            }
            var servers: [IPAddressLiteral] = []
            for raw in rawServers {
                guard let server = canonicalLiteral(raw) else { return nil }
                servers.append(server)
            }
            var skipped: [EngineNetworkReport.SkippedDNSServer] = []
            for raw in rawSkipped {
                guard raw.objectKeys == ["reason", "server"], let server = raw.member("server").flatMap(canonicalLiteral),
                      let reason = raw.member("reason").flatMap(CodecScalars.string(from:))
                          .flatMap(EngineNetworkReport.DNSServerSkipReason.init(rawValue:))
                else { return nil }
                skipped.append(.init(server: server, reason: reason))
            }
            guard let plan = try? EngineNetworkReport.DNSPlan(servers: servers, matchDomainCount: matchCount, firstMatchDomain: first, skippedServers: skipped)
            else { return nil }
            return (state, plan, domains, diagnosis)
        }
    }

    private static func canonicalLiteral(_ value: JSONValue) -> IPAddressLiteral? {
        guard let text = CodecScalars.string(from: value), let literal = IPAddressLiteral(rawValue: text), literal.rawValue == text
        else { return nil }
        return literal
    }

    private static func canonicalDomain(_ value: JSONValue) -> DNSDomain? {
        guard let text = CodecScalars.string(from: value), let domain = DNSDomain(rawValue: text), domain.rawValue == text else { return nil }
        return domain
    }

    private static func overflow(_ value: JSONValue) -> Int? {
        guard case .number(let token)? = value.member("skippedOverflow"), let integer = Int(token),
              (0...Int(EngineNetworkReport.maximumSkippedOverflow)).contains(integer) else { return nil }
        return integer
    }

    private static func count(_ value: JSONValue, _ key: String) -> Int? {
        value.member(key).flatMap(CodecScalars.uint16(from:)).map(Int.init)
    }
}
