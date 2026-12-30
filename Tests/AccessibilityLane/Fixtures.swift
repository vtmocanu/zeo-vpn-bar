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
    /// The tabs of a new profile, which the lane's editors are for.
    static let editorTabs: [ProfileEditorTab] = [.general, .signInAndTrust, .checks]
    static let editorTitles: [ProfileEditorTab: String] = [
        .general: "PRD 43 editor general", .signInAndTrust: "PRD 43 editor sign-in and trust",
        .checks: "PRD 53 editor checks",
    ]
    /// Names a screen reader must find on each editor tab. The tab strip and
    /// the footer are on all; a hidden tab's controls are on none.
    static func editorNames(_ tab: ProfileEditorTab) -> [String] {
        let shared = ["General", "Sign-in and trust", "Checks", "Cancel", "Save", "Save and connect"]
        switch tab {
        case .general:
            return shared + ["Menu bar letter", "Server 1 host", "Server 1 port", "Remove server 1", "Move server 1 down",
                             "Server 2 host", "Server 2 port", "Remove server 2", "Move server 2 up", "Add backup server",
                             "Start a new connection automatically if this one ends"]
        case .signInAndTrust:
            // Before macOS 15 the card explains why there is no Import button.
            let certificate: String
            if #available(macOS 15, *) {
                certificate = "Import client certificate"
            } else {
                certificate = UIText.clientIdentity(.importRequiresMacOS15)
            }
            return shared + [certificate, "Server pin 1", "Remove pin 1", "Add pin"]
        case .routes: return shared // not in `editorTabs`
        case .checks:
            // A VPN that is not saved yet.
            return shared + ["Save this VPN first. Then you can add checks to it."]
        }
    }
    static func editorHiddenName(_ tab: ProfileEditorTab) -> String {
        tab == .general ? "Server pin 1" : "Server 1 host"
    }
    static func editorDraft() -> ProfileDraft {
        var draft = ProfileDraft(displayName: "Profile A", endpoints: [
            .init(host: "vpn.example.com", port: "443"), .init(host: "vpn-b.example.com", port: "8443"),
        ])
        draft.openConnect = OpenConnectDraft()
        return draft
    }
    static let certificateEditorTitle = "PRD 56 editor with a certificate"
    /// A draft with a certificate that has no stored details.
    static func certificateDraft() -> ProfileDraft {
        var draft = editorDraft()
        draft.openConnect?.clientIdentityID = ClientIdentityID()
        return draft
    }
    static var certificateNames: [String] {
        var names = ["Client certificate", CertificateCardDisplay.notAvailable, "Remove client certificate"]
        if #available(macOS 15, *) { names += ["Replace client certificate", "Show details"] }
        return names
    }
    static func requireCertificate(_ values: [String]) throws {
        guard certificateNames.allSatisfy(values.contains) else { throw AXObservationFailure.missingExpectedText }
    }
    static func requireEditor(_ values: [String], tab: ProfileEditorTab) throws {
        guard editorNames(tab).allSatisfy(values.contains) else { throw AXObservationFailure.missingExpectedText }
        guard !values.contains(editorHiddenName(tab)) else { throw AXObservationFailure.unsafeText }
    }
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
                           "Server asks a question", "utun256 · 192.0.2.10", "Answer, AX-profile B",
                           "Reported by the VPN gateway", "Waiting for the Keychain", "Try again",
                           FailureCopy(.pinMismatch).explanation, "Cancel reconnecting"] + setupTexts + helperTexts + [certificateWarning]
    }
    /// The setup page of a model that was never started: no helper yet.
    static var setupTexts: [String] {
        let setup = SetupDisplay(helperStatus: .unavailable)
        return [setup.helper, setup.addVPN, setup.connect].map(\.accessibilityLabel)
            + [SetupChoice.openVPN.title, SetupChoice.openVPN.text(importsCertificates: true)]
    }
    /// The Helper page of the same model.
    static var helperTexts: [String] {
        let page = HelperPageDisplay(status: .unavailable)
        return [page.title, page.body]
    }
    static let certificateWarning = "Client certificate expires today"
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
        func row(_ id: String, _ name: String, _ state: ProfileRuntimeState, _ control: ConnectControl,
                 warning: String? = nil) throws -> PopoverRowDisplay {
            var details = try runtimeDetails()
            details.attemptID = attempt
            return PopoverRowDisplay(id: ProfileID(rawValue: id)!, name: name, state: state, details: details,
                                     control: control, canRetryCleanup: true, warning: warning)
        }
        let rows = [
            try row("00000000-0000-4000-8000-000000000021", "AX-profile A", .connected(attempt), .disconnect,
                    warning: certificateWarning),
            try row("00000000-0000-4000-8000-000000000022", "AX-profile B",
                    .waitingForAuthentication(attempt, .engineChallenge(try form())), .cancel),
            try row("00000000-0000-4000-8000-000000000023", "AX-profile C", .failed(.gatewayUnreachable), .connect),
        ]
        return PopoverDisplay(header: MenuBarIconDisplay(storeStatus: .ready, rows: rows).header, content: .rows(rows),
                              pendingDeletions: nil, helper: HelperStatus.notIncludedInThisBuild.title, version: "0", canAddProfile: true)
    }
    static var statusCards: [StatusCardDisplay] {
        let attempt = AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!
        return [
            StatusCardDisplay(state: .waitingForCredentialAccess(attempt), control: .cancel),
            StatusCardDisplay(state: .failed(.pinMismatch), control: .connect),
            StatusCardDisplay(state: .failed(.gatewayUnreachable), control: .connect, reconnect: .waiting(number: 1, next: .now)),
        ]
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
            gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!, overflow: [])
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
        try AXFixtures.requireCertificate(AXFixtures.certificateNames)
        do { try AXFixtures.requireCertificate(Array(AXFixtures.certificateNames.dropLast())); throw AXObservationFailure.unavailable }
        catch AXObservationFailure.missingExpectedText {}
        for tab in AXFixtures.editorTabs {
            let names = AXFixtures.editorNames(tab)
            try AXFixtures.requireEditor(names, tab: tab)
            do { try AXFixtures.requireEditor(Array(names.dropLast()), tab: tab); throw AXObservationFailure.unavailable }
            catch AXObservationFailure.missingExpectedText {}
            do { try AXFixtures.requireEditor(names + [AXFixtures.editorHiddenName(tab)], tab: tab); throw AXObservationFailure.unavailable }
            catch AXObservationFailure.unsafeText {}
        }
    }
}
#endif
