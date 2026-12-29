#if DEBUG
import Foundation
import ProfileStore
import PrivilegedIPC
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

enum AXFixtures {
    static let productionTitle = "M9 production views"
    static let controlTitle = "M9 unfiltered control"
    static let rawMessage = "AX-message\nline\u{202E}direction"
    static let rawBanner = "AX-banner\rline\u{200B}hidden"
    static let rawError = "AX-error\u{2028}separator"
    static let rawTextLabel = "AX-text\tlabel"
    static let rawPasswordLabel = "AX-password\u{2029}label"
    static let rawSelectLabel = "AX-select\u{202E}label"
    static let rawOptionLabel = "AX-option\u{200B}label"
    static let rawValues = [rawMessage, rawBanner, rawError, rawTextLabel, rawPasswordLabel, rawSelectLabel, rawOptionLabel]
    static let overdraw = "AX-overdraw " + String(repeating: "A" + String(repeating: "\u{0301}", count: 64), count: 6)
    static let diagnostic = "AX-diagnostic **literal** [label](https://example.com)"
    static var sanitizedValues: [String] { rawValues.map { GatewayDisplayText($0, maximumCharacters: 1024).value } }
    static var requiredValues: [String] {
        sanitizedValues + [diagnostic, "Connection details", "Diagnostics", "Received, not applied", "192.0.2.10/32", "1400", "domain.example.com", overdraw,
                           "Server asks a question", "utun256 · 192.0.2.10", "Answer, AX-profile B"]
    }
    static func form() throws -> GatewayAuthForm {
        try GatewayAuthForm(promptID: ChallengePromptID(rawValue: 1)!, formID: GatewayFormID(rawValue: "_challenge")!,
            message: rawMessage, banner: rawBanner, errorText: rawError, fields: [
                .init(name: GatewayAuthFieldName(rawValue: "text")!, label: rawTextLabel, kind: .text),
                .init(name: GatewayAuthFieldName(rawValue: "password")!, label: rawPasswordLabel, kind: .password),
                .init(name: GatewayAuthFieldName(rawValue: "select")!, label: rawSelectLabel,
                      kind: .select([.init(index: 3, label: rawOptionLabel)])),
            ])
    }
    static func popover() throws -> PopoverDisplay {
        let attempt = AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!
        func row(_ id: String, _ name: String, _ state: ProfileRuntimeState, _ control: ConnectControl) throws -> PopoverRowDisplay {
            var details = try runtimeDetails()
            details.attemptID = attempt
            return PopoverRowDisplay(id: ProfileID(rawValue: id)!, name: name, state: state, details: details,
                                     control: control, canRetryCleanup: true)
        }
        let rows = [
            try row("00000000-0000-4000-8000-000000000021", "AX-profile A", .connected(attempt), .disconnect),
            try row("00000000-0000-4000-8000-000000000022", "AX-profile B",
                    .waitingForAuthentication(attempt, .engineChallenge(try form())), .cancel),
            try row("00000000-0000-4000-8000-000000000023", "AX-profile C", .failed(.gatewayUnreachable), .connect),
        ]
        return PopoverDisplay(header: MenuBarIconDisplay(storeStatus: .ready, rows: rows).header, content: .rows(rows),
                              pendingDeletions: nil, helper: HelperStatus.notIncludedInThisBuild.title, version: "0", canAddProfile: true)
    }
    static func details() throws -> ConnectionDetailsDisplay { ConnectionDetailsDisplay(try runtimeDetails()) }
    static func runtimeDetails() throws -> RuntimeConnectionDetails {
        var value = RuntimeConnectionDetails.empty
        value.interfaceName = TunnelInterfaceName(rawValue: "utun256")!
        value.metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.10")!, netmask: IPAddressLiteral(rawValue: "255.255.255.0")!),
            ipv6: nil, mtu: 1400, dnsServers: [IPAddressLiteral(rawValue: "192.0.2.53")!],
            defaultDomain: DNSDomain(rawValue: "domain.example.com"), splitDNSDomains: [],
            ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!, overflow: false)
        value.diagnostics = [EngineDiagnosticLine(rawValue: diagnostic)!]
        return value
    }
}

enum AXObservationFailure: String, Error { case missingExpectedText, unsafeText, unavailable, limit, untrusted, identity }
struct AXTextPolicy {
    static func requireSafe(_ values: [String]) throws {
        guard !AXFixtures.rawValues.contains(where: { raw in values.contains(where: { $0.contains(raw) }) }) else {
            throw AXObservationFailure.unsafeText
        }
    }
    static func requireProduction(_ values: [String]) throws {
        try requireSafe(values)
        guard AXFixtures.requiredValues.allSatisfy({ expected in values.contains(where: { $0.contains(expected) }) }) else {
            throw AXObservationFailure.missingExpectedText
        }
    }
    static func selfTest() throws {
        try requireProduction(AXFixtures.requiredValues)
        do { try requireProduction(Array(AXFixtures.requiredValues.dropLast())); throw AXObservationFailure.unavailable }
        catch AXObservationFailure.missingExpectedText {}
        for raw in AXFixtures.rawValues {
            do { try requireProduction(AXFixtures.requiredValues + [raw]); throw AXObservationFailure.unavailable }
            catch AXObservationFailure.unsafeText {}
        }
        guard AXFixtures.rawValues.allSatisfy({ !AXFixtures.sanitizedValues.contains($0) }),
              GatewayDisplayText(AXFixtures.overdraw, maximumCharacters: 1024).value == AXFixtures.overdraw,
              AXFixtures.overdraw.unicodeScalars.count > AXFixtures.overdraw.count else { throw AXObservationFailure.unavailable }
        _ = try AXFixtures.form(); _ = try AXFixtures.details(); _ = try AXFixtures.popover()
    }
}
#endif
