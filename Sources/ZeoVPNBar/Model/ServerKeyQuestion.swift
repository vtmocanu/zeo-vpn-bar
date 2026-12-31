import Foundation
import OpenConnectEngine
import VPNCore

/// The question whether to trust the key a server showed. It holds only what
/// the window shows; the names in it come from the server and are untrusted.
struct ServerKeyQuestion: Equatable, Identifiable, Sendable {
    /// What the user pressed, which names the approval button.
    enum Purpose: Equatable, Sendable {
        case save
        case connect
    }

    let id = UUID()
    let report: ServerKeyReport
    let purpose: Purpose

    /// Only for the layout: longer names would push the buttons off a small
    /// screen. The pin below them is always whole.
    static let maximumNameCharacters = 100
    static let title = "Trust this server?"
    static let comparedLabel = "I compared this pin with my IT team or another trusted source"
    static let sharedKeyNote = "Other servers and services that use the same key can also receive your sign-in, "
        + "if this server sends the connection to them."

    var approveTitle: String { purpose == .connect ? "Trust and Connect" : "Trust and Save" }
    /// Without macOS's trust only a person's comparison can approve.
    var needsComparison: Bool { report.opinion != .trusted }

    var server: String {
        let host = DisplayText.sanitize(report.endpoint.host)
        return (host.contains(":") ? "[\(host)]" : host) + ":\(report.endpoint.port)"
    }

    var name: String { Self.shown(report.subject) }
    var issuer: String { Self.shown(report.issuer) }

    func validity(calendar: Calendar = .current, locale: Locale = .current) -> String {
        var style = Date.FormatStyle(date: .abbreviated, time: .omitted, locale: locale, calendar: calendar)
        style.timeZone = calendar.timeZone
        return report.notBefore.formatted(style) + " to " + report.notAfter.formatted(style)
    }

    var opinion: String {
        let host = DisplayText.sanitize(report.endpoint.host)
        return switch report.opinion {
        case .trusted where report.needsAddedTrust:
            "macOS trusts this certificate for \(host), but only because of an issuer or certificate that was added to this Mac."
        case .trusted: "macOS trusts this certificate for \(host)."
        case .notTrusted: "macOS does not trust this certificate for \(host)."
        case .notChecked: "macOS could not check this certificate for \(host)."
        }
    }

    private static func shown(_ name: String?) -> String {
        let text = name.map { GatewayDisplayText($0, maximumCharacters: maximumNameCharacters).value } ?? ""
        return text.isEmpty ? "Not given" : text
    }
}
