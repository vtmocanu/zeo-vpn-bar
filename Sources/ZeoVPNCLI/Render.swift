import AppControl
import Foundation

/// The terminal boundary: every string from the app passes through here
/// before it is written, so no stored or gateway text can move the cursor,
/// set a title, or start an escape sequence.
enum CLIText {
    /// Replaces C0 and C1 controls, DEL, and line and paragraph separators
    /// with U+FFFD.
    static func clean(_ text: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 0x00...0x1F, 0x7F...0x9F, 0x2028, 0x2029:
                scalars.append("\u{FFFD}")
            default:
                scalars.append(scalar)
            }
        }
        return String(scalars)
    }
}

/// Text and JSON renderings. JSON is the wire model itself with sorted keys,
/// so it is stable for scripts. The encoder escapes only C0 controls, so the
/// JSON boundary below also escapes DEL, the C1 controls and the line and
/// paragraph separators: a terminal reading the output sees no raw control.
public enum CLIRender {
    // MARK: JSON

    static func json<Value: Encodable>(_ value: Value) -> String {
        let encoder = ControlCodec.encoder()
        encoder.outputFormatting.insert(.prettyPrinted)
        guard let data = try? encoder.encode(value) else { return "{}\n" }
        return escapeTerminalControls(String(decoding: data, as: UTF8.self)) + "\n"
    }

    /// One compact JSON document per line, for following.
    static func jsonLine<Value: Encodable>(_ value: Value) -> String {
        guard let data = try? ControlCodec.encoder().encode(value) else { return "{}\n" }
        return escapeTerminalControls(String(decoding: data, as: UTF8.self)) + "\n"
    }

    /// Rewrites each such scalar as a `\uXXXX` escape. They can occur only
    /// inside JSON strings (the encoder's own syntax is ASCII), where the
    /// escape decodes to the same value, so the document's data is unchanged.
    static func escapeTerminalControls(_ json: String) -> String {
        var out = String.UnicodeScalarView()
        for scalar in json.unicodeScalars {
            switch scalar.value {
            case 0x7F...0x9F, 0x2028, 0x2029:
                for unit in String(format: "\\u%04x", scalar.value).unicodeScalars { out.append(unit) }
            default:
                out.append(scalar)
            }
        }
        return String(out)
    }

    // MARK: Text

    public static func text(_ status: ControlStatus) -> String {
        var out = CLIText.clean(status.app.helperText) + "\n"
        switch status.app.store {
        case "ready": break
        case "recovery": out += "Profile storage needs recovery; open the app.\n"
        case "unreadable": out += "Profile storage could not be read; open the app.\n"
        default: out += "Profile storage: " + CLIText.clean(status.app.store) + "\n"
        }
        if status.profiles.isEmpty {
            out += "No profiles.\n"
            return out
        }
        for profile in status.profiles {
            out += "\n" + CLIText.clean(profile.name) + ": " + CLIText.clean(profile.stateText) + "\n"
            out += "  id: " + CLIText.clean(profile.id) + "\n"
            if let line = profile.reconnect?.text ?? profile.reconnectStopped { out += "  " + CLIText.clean(line) + "\n" }
            if let cleanup = profile.cleanup {
                for failure in cleanup.failures { out += "  cleanup: " + CLIText.clean(failure) + "\n" }
                out += cleanup.retryable ? "  cleanup can be retried in the app\n" : "  cleanup needs attention in the app\n"
            }
            guard let connection = profile.connection else { continue }
            if let interface = connection.interface { out += "  interface: " + CLIText.clean(interface) + "\n" }
            if connection.reconnecting { out += "  reconnecting\n" }
            for row in connection.settings where !row.values.isEmpty {
                out += "  " + CLIText.clean(row.title) + ": " + row.values.map(CLIText.clean).joined(separator: ", ") + "\n"
            }
            if connection.settingsOverflow { out += "  (the gateway sent more settings than the app keeps)\n" }
            if let dns = connection.dns {
                out += "  " + CLIText.clean(dns.text) + "\n"
                if let warning = dns.warning { out += "  " + CLIText.clean(warning) + "\n" }
                for line in dns.skipped { out += "    not used: " + CLIText.clean(line) + "\n" }
            }
        }
        return out
    }

    public static func text(_ logs: ControlLogs, following: Bool) -> String {
        var out = ""
        for profile in logs.profiles {
            out += "== " + CLIText.clean(profile.name) + " ==\n"
            if profile.lines.isEmpty {
                out += following ? "(no lines yet)\n" : "(no diagnostic lines for the current attempt)\n"
            }
            for line in profile.lines { out += CLIText.clean(line) + "\n" }
        }
        if logs.profiles.isEmpty { out += "No profiles.\n" }
        return out
    }

    public static func text(_ event: ControlLogEvent) -> String {
        let prefix = "[" + CLIText.clean(event.name) + "] "
        var out = ""
        if event.droppedFrames > 0 {
            out += prefix + "-- \(event.droppedFrames) updates were dropped because output fell behind --\n"
        }
        if event.attemptEnded { out += prefix + "-- attempt ended --\n" }
        if event.attemptStarted { out += prefix + "-- new attempt --\n" }
        if event.skippedLines > 0 {
            out += prefix + "-- \(event.skippedLines) lines arrived too fast and were not retained --\n"
        }
        if event.helperLinesMayBeMissing { out += prefix + "-- some helper lines may be missing --\n" }
        for line in event.lines { out += prefix + CLIText.clean(line) + "\n" }
        return out
    }

    // MARK: Actions

    public static func progress(_ state: ControlStateEvent) -> String {
        CLIText.clean(state.name) + ": " + CLIText.clean(state.stateText) + "\n"
    }

    /// Printed once per distinct input request, to the error stream, so a script
    /// reading the output stream is not confused by it.
    public static func inputNotice(_ state: ControlStateEvent) -> String {
        let name = CLIText.clean(state.name)
        return "zeovpn: " + name + " needs input in the app: open Zeo VPN Bar and select " + name + ".\n"
    }

    public static func text(_ result: ControlActionResult) -> String {
        var out = ""
        switch result.outcome {
        case .reached, .failed, .cleanupPending, .endedDisconnected: out += progress(result.state)
        case .refused: out += CLIText.clean(result.state.name) + ": not started\n"
        case .deleted: out += CLIText.clean(result.state.name) + ": deleted\n"
        case .staleAttempt: out += CLIText.clean(result.state.name) + ": that attempt is not current; nothing changed\n"
        }
        if let message = result.message { out += "  " + CLIText.clean(message) + "\n" }
        if let cleanup = result.cleanup {
            for failure in cleanup.failures { out += "  cleanup: " + CLIText.clean(failure) + "\n" }
            out += cleanup.retryable ? "  cleanup can be retried in the app\n" : "  cleanup needs attention in the app\n"
        }
        return out
    }
}

// MARK: Profile creation

extension CLIRender {
    public static func text(_ created: ControlProfileCreated) -> String {
        CLIText.clean(created.name) + ": created\n  id: " + CLIText.clean(created.id) + "\n"
    }

    public static func text(_ renamed: ControlProfileRenamed) -> String {
        CLIText.clean(renamed.name) + ": renamed\n  id: " + CLIText.clean(renamed.id) + "\n"
    }

    /// `profile add`'s fields, one per line, in its option names.
    public static func text(_ settings: ControlProfileSettings) -> String {
        var out = CLIText.clean(settings.name) + "\n  id: " + CLIText.clean(settings.id) + "\n"
        let protocolName: String
        switch settings.engineProtocol {
        case "anyConnect": protocolName = "anyconnect"
        case "globalProtect": protocolName = "globalprotect"
        case let other?: protocolName = CLIText.clean(other)
        case nil: protocolName = "not configured"
        }
        out += "  protocol: " + protocolName + "\n"
        if let entry = settings.gpEntry { out += "  gp-entry: " + CLIText.clean(entry) + "\n" }
        if let group = settings.authGroup { out += "  group: " + CLIText.clean(group) + "\n" }
        if let username = settings.username { out += "  username: " + CLIText.clean(username) + "\n" }
        for endpoint in settings.endpoints {
            let host = endpoint.host.contains(":") ? "[" + endpoint.host + "]" : endpoint.host
            out += "  endpoint: " + CLIText.clean(host) + ":" + CLIText.clean(endpoint.port) + "\n"
        }
        for pin in settings.serverPins { out += "  pin: " + CLIText.clean(pin) + "\n" }
        return out
    }

    /// To the error stream, so a script reading the ID is not confused by it.
    public static func sharedNameNotice(name: String, id: String) -> String {
        "zeovpn: another profile is also named " + CLIText.clean(name)
            + "; select this one by its ID, " + CLIText.clean(id) + ".\n"
    }

    /// Every refused field, in the editor's wording; values are never echoed.
    public static func text(fieldErrors: [ControlFieldError], heading: String = "the profile was not created") -> String {
        var out = "zeovpn: " + heading + ":\n"
        for error in fieldErrors {
            out += "  " + label(error) + ": " + CLIText.clean(error.message) + "\n"
        }
        return out
    }

    static func label(_ error: ControlFieldError) -> String {
        let field = CLIText.clean(error.field)
        guard let index = error.index else { return field }
        switch error.field {
        case "host", "port": return "endpoint \(index + 1) " + field
        case "duplicateEndpoint": return "endpoint \(index + 1)"
        case "serverPin": return "pin \(index + 1)"
        default: return field + " \(index + 1)"
        }
    }
}

// MARK: Quit

/// `zeovpn quit`'s one result object.
public struct CLIQuitResult: Encodable, Equatable, Sendable {
    public enum Outcome: String, Encodable, Sendable {
        /// The app's process has exited.
        case quit
        /// The app had not quit when the time ran out.
        case timedOut
        /// The app closed the connection without confirming the quit and
        /// was still running when the time ran out.
        case unconfirmed
        /// quit --expect-attempt: the app refused and keeps running.
        case refused
    }

    public let outcome: Outcome
    public let message: String?
    /// For `refused`: `busy` or `staleAttempt`.
    public let reason: String?

    public init(outcome: Outcome, message: String?, reason: String? = nil) {
        self.outcome = outcome
        self.message = message
        self.reason = reason
    }
}

/// One line of `connect --json-lines`.
public struct CLITrackedLine: Encodable, Equatable, Sendable {
    public enum Event: String, Encodable, Sendable {
        /// The token of the attempt the connect asked for. It only names
        /// that attempt; a state carrying it, or a `reached` result, shows
        /// that it started.
        case accepted
        case state
        case result
    }

    public let event: Event
    /// On `state`, set only when the state belongs to the connect's own
    /// attempt; on `result`, the token the connect asked for.
    public let attempt: String?
    public let state: ControlStateEvent?
    public let result: ControlActionResult?

    public init(event: Event, attempt: String?, state: ControlStateEvent? = nil, result: ControlActionResult? = nil) {
        self.event = event
        self.attempt = attempt
        self.state = state
        self.result = result
    }
}

extension CLIRender {
    public static func text(_ result: CLIQuitResult) -> String {
        switch result.outcome {
        case .quit: return "Zeo VPN Bar: quit\n"
        case .timedOut: return "Zeo VPN Bar: still running when the time ran out\n"
            + (result.message.map { "  " + CLIText.clean($0) + "\n" } ?? "")
        case .unconfirmed: return "Zeo VPN Bar: quit not confirmed\n"
            + (result.message.map { "  " + CLIText.clean($0) + "\n" } ?? "")
        case .refused: return "Zeo VPN Bar: quit refused; still running\n"
            + (result.message.map { "  " + CLIText.clean($0) + "\n" } ?? "")
        }
    }
}

// MARK: Helper

extension CLIRender {
    public static func progress(_ state: ControlHelperState) -> String {
        "Helper: " + CLIText.clean(state.text) + "\n"
    }

    public static func text(_ result: ControlHelperResult) -> String {
        var out: String
        switch result.outcome {
        case .ready: out = "Helper: ready\n"
        case .removed: out = "Helper: removed\n"
        case .resumed: out = "Helper: resumed\n"
        case .approvalRequired: out = "Helper: approval required in System Settings\n"
        case .refused: out = "Helper: not changed\n"
        case .failed: out = "Helper: failed\n"
        case .incomplete: out = "Helper: removal incomplete; the helper stays paused\n"
        case .timedOut: out = "Helper: still waiting when the time ran out\n"
        }
        if let message = result.message { out += "  " + CLIText.clean(message) + "\n" }
        if result.outcome == .incomplete, let helper = result.helper {
            if let profiles = helper.profiles {
                out += "  lease records remain for: " + profiles.map(CLIText.clean).joined(separator: ", ") + "\n"
            } else {
                out += "  the app's lease records could not be read\n"
            }
        }
        return out
    }
}
