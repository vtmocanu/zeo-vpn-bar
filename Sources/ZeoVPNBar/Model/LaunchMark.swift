import CoreServices
import Darwin
import Foundation

/// Whether macOS says that it opened the app as a login item.
///
/// It is reported in `zeovpn status --json` everywhere. Connecting at login acts
/// on it only on the exact builds of macOS where it was measured on a real Mac,
/// so that no update that nobody measured can connect anything.
enum LaunchMark {
    /// Builds as macOS names them, such as "27A100". Add one only with the
    /// record of its measurement in PRD #139.
    static let measuredBuilds: [String] = []

    static func isMeasured(_ build: String?, in measured: [String] = measuredBuilds) -> Bool {
        build.map(measured.contains) ?? false
    }

    /// The build of macOS that runs; nil when the system does not say.
    static var runningBuild: String? {
        var length = 0
        guard sysctlbyname("kern.osversion", nil, &length, nil, 0) == 0, length > 1 else { return nil }
        var text = [UInt8](repeating: 0, count: length)
        guard sysctlbyname("kern.osversion", &text, &length, nil, 0) == 0 else { return nil }
        return String(decoding: text.prefix { $0 != 0 }, as: UTF8.self)
    }

    /// Nil when `event` is not the one that opens an app: then nothing is known.
    static func openedAtLogin(_ event: NSAppleEventDescriptor?) -> Bool? {
        guard let event, event.eventClass == AEEventClass(kCoreEventClass), event.eventID == AEEventID(kAEOpenApplication)
        else { return nil }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }
}
