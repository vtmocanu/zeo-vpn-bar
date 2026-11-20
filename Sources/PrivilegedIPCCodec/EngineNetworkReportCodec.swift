import Foundation
import PrivilegedIPC
import VPNCore

/// The `engine.status` `network` object on route-slice sessions. Exact keys;
/// every count bounded; unknown tokens refused.
public enum EngineNetworkReportCodec {
    static let keys: Set<String> = [
        "dnsDomainsNotApplied", "dnsServersNotApplied", "failure", "installedRouteCount", "protectionRouteCount",
        "retainedProtectionCount", "reusedHostRouteCount", "skipped", "skippedOverflow",
    ]

    public static func payload(_ report: EngineNetworkReport) -> JSONValue {
        .object([
            "dnsDomainsNotApplied": CodecScalars.numberToken(report.dnsDomainsNotApplied),
            "dnsServersNotApplied": CodecScalars.numberToken(report.dnsServersNotApplied),
            "failure": report.failure.map { .string($0.rawValue) } ?? .null,
            "installedRouteCount": CodecScalars.numberToken(report.installedRouteCount),
            "protectionRouteCount": CodecScalars.numberToken(report.protectionRouteCount),
            "retainedProtectionCount": CodecScalars.numberToken(report.retainedProtectionCount),
            "reusedHostRouteCount": CodecScalars.numberToken(report.reusedHostRouteCount),
            "skipped": .array(report.skipped.map { .object(["prefix": .string($0.prefix.rawValue), "reason": .string($0.reason.rawValue)]) }),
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
              let failureValue = value.member("failure")
        else { return nil }
        let failure: EngineNetworkReport.Failure?
        switch failureValue {
        case .null: failure = nil
        default:
            guard let token = CodecScalars.string(from: failureValue), let parsed = EngineNetworkReport.Failure(rawValue: token) else { return nil }
            failure = parsed
        }
        var skipped: [EngineNetworkReport.Skipped] = []
        for raw in rawSkipped {
            guard raw.objectKeys == ["prefix", "reason"],
                  let prefixText = raw.member("prefix").flatMap(CodecScalars.string(from:)),
                  let prefix = IPPrefix(rawValue: prefixText), prefix.rawValue == prefixText,
                  let reason = raw.member("reason").flatMap(CodecScalars.string(from:)).flatMap(EngineNetworkReport.SkipReason.init(rawValue:))
            else { return nil }
            skipped.append(.init(prefix: prefix, reason: reason))
        }
        return try? EngineNetworkReport(installedRouteCount: installed, protectionRouteCount: protections, reusedHostRouteCount: reused,
                                        retainedProtectionCount: retained, skipped: skipped, skippedOverflow: overflow,
                                        dnsServersNotApplied: servers, dnsDomainsNotApplied: domains, failure: failure)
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
