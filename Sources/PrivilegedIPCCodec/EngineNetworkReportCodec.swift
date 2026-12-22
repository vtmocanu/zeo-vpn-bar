import Foundation
import PrivilegedIPC
import VPNCore

/// The `engine.status` `network` object on route-slice sessions. Exact keys;
/// every count bounded; unknown tokens refused.
public enum EngineNetworkReportCodec {
    static let keys: Set<String> = [
        "dns", "dnsDomainsNotApplied", "dnsServersNotApplied", "failure", "installedRouteCount", "protectionRouteCount",
        "retainedProtectionCount", "reusedHostRouteCount", "skipped", "skippedOverflow",
    ]

    public static func payload(_ report: EngineNetworkReport) -> JSONValue {
        .object([
            "dns": report.dns.map { dnsPayload($0, plan: report.dnsPlan, skippedDomains: report.dnsSkippedDomains) } ?? .null,
            "dnsDomainsNotApplied": CodecScalars.numberToken(report.dnsDomainsNotApplied),
            "dnsServersNotApplied": CodecScalars.numberToken(report.dnsServersNotApplied),
            "failure": report.failure.map { .string($0.rawValue) } ?? .null,
            "installedRouteCount": CodecScalars.numberToken(report.installedRouteCount),
            "protectionRouteCount": CodecScalars.numberToken(report.protectionRouteCount),
            "retainedProtectionCount": CodecScalars.numberToken(report.retainedProtectionCount),
            "reusedHostRouteCount": CodecScalars.numberToken(report.reusedHostRouteCount),
            "skipped": .array(report.skipped.map(skippedPayload)),
            "skippedOverflow": CodecScalars.numberToken(report.skippedOverflow),
        ])
    }

    public static func decode(_ value: JSONValue) -> EngineNetworkReport? {
        guard value.objectKeys == keys,
              let installed = count(value, "installedRouteCount"), let protections = count(value, "protectionRouteCount"),
              let reused = count(value, "reusedHostRouteCount"), let retained = count(value, "retainedProtectionCount"),
              let overflow = overflow(value), let servers = count(value, "dnsServersNotApplied"),
              let domains = count(value, "dnsDomainsNotApplied"),
              case .array(let rawSkipped)? = value.member("skipped"), rawSkipped.count <= EngineNetworkReport.maximumSkipped,
              let failureValue = value.member("failure"), let dnsValue = value.member("dns")
        else { return nil }
        let dns: EngineNetworkReport.DNSState?, dnsPlan: EngineNetworkReport.DNSPlan?
        var dnsSkippedDomains: [EngineNetworkReport.SkippedDNSDomain] = []
        switch dnsValue {
        case .null: dns = nil; dnsPlan = nil
        default:
            guard let decoded = decodeDNS(dnsValue) else { return nil }
            (dns, dnsPlan, dnsSkippedDomains) = (decoded.state, decoded.plan, decoded.skippedDomains)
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
        return try? EngineNetworkReport(installedRouteCount: installed, protectionRouteCount: protections, reusedHostRouteCount: reused,
                                        retainedProtectionCount: retained, skipped: skipped, skippedOverflow: overflow,
                                        dnsServersNotApplied: servers, dnsDomainsNotApplied: domains, failure: failure, dns: dns,
                                        dnsPlan: dnsPlan, dnsSkippedDomains: dnsSkippedDomains)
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

    /// `dns` is `{state, plan, skippedDomains}`; `plan` is null or
    /// `{servers, matchDomainCount, skippedServers}`. Literals and domains
    /// must be canonical; the report's own checks then apply.
    private static func dnsPayload(_ state: EngineNetworkReport.DNSState, plan: EngineNetworkReport.DNSPlan?,
                                   skippedDomains: [EngineNetworkReport.SkippedDNSDomain]) -> JSONValue {
        .object([
            "state": .string(state.rawValue),
            "plan": plan.map { plan in
                .object([
                    "servers": .array(plan.servers.map { .string($0.rawValue) }),
                    "matchDomainCount": CodecScalars.numberToken(UInt16(plan.matchDomainCount)),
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

    private static func decodeDNS(_ value: JSONValue) -> (state: EngineNetworkReport.DNSState, plan: EngineNetworkReport.DNSPlan?,
                                                          skippedDomains: [EngineNetworkReport.SkippedDNSDomain])? {
        guard value.objectKeys == ["plan", "skippedDomains", "state"],
              let state = value.member("state").flatMap(CodecScalars.string(from:)).flatMap(EngineNetworkReport.DNSState.init(rawValue:)),
              let planValue = value.member("plan"),
              case .array(let rawDomains)? = value.member("skippedDomains"), rawDomains.count <= EngineNetworkReport.maximumDNSDomains
        else { return nil }
        var domains: [EngineNetworkReport.SkippedDNSDomain] = []
        for raw in rawDomains {
            guard raw.objectKeys == ["domain", "reason"], let domain = raw.member("domain").flatMap(canonicalDomain),
                  let reason = raw.member("reason").flatMap(CodecScalars.string(from:))
                      .flatMap(EngineNetworkReport.DNSDomainSkipReason.init(rawValue:))
            else { return nil }
            domains.append(.init(domain: domain, reason: reason))
        }
        switch planValue {
        case .null: return (state, nil, domains)
        default:
            guard planValue.objectKeys == ["matchDomainCount", "servers", "skippedServers"],
                  case .array(let rawServers)? = planValue.member("servers"), rawServers.count <= EngineNetworkMetadata.maximumDNSServers,
                  case .array(let rawSkipped)? = planValue.member("skippedServers"),
                  rawSkipped.count <= EngineNetworkMetadata.maximumDNSServers,
                  let matchCount = count(planValue, "matchDomainCount")
            else { return nil }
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
            guard let plan = try? EngineNetworkReport.DNSPlan(servers: servers, matchDomainCount: matchCount, skippedServers: skipped)
            else { return nil }
            return (state, plan, domains)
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
