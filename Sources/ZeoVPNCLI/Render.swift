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
/// so it is stable for scripts; JSON escaping already neutralizes controls.
public enum CLIRender {
    // MARK: JSON

    static func json<Value: Encodable>(_ value: Value) -> String {
        let encoder = ControlCodec.encoder()
        encoder.outputFormatting.insert(.prettyPrinted)
        guard let data = try? encoder.encode(value) else { return "{}\n" }
        return String(decoding: data, as: UTF8.self) + "\n"
    }

    /// One compact JSON document per line, for following.
    static func jsonLine<Value: Encodable>(_ value: Value) -> String {
        guard let data = try? ControlCodec.encoder().encode(value) else { return "{}\n" }
        return String(decoding: data, as: UTF8.self) + "\n"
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
}
