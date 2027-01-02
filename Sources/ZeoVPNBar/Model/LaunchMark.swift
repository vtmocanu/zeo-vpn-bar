import CoreServices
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

    /// Nil when `event` is not the one that opens an app: then nothing is known.
    static func openedAtLogin(_ event: NSAppleEventDescriptor?) -> Bool? {
        guard let event, event.eventClass == AEEventClass(kCoreEventClass), event.eventID == AEEventID(kAEOpenApplication)
        else { return nil }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }
}
