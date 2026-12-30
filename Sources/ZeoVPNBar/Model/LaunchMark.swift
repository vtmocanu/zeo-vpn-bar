import CoreServices
import Foundation

/// Whether macOS says that it opened the app as a login item.
///
/// It is reported in `zeovpn status --json` everywhere. Connecting at login acts
/// on it only on the versions of macOS where it was measured on a real Mac.
enum LaunchMark {
    struct Version: Equatable, Sendable {
        let major: Int
        let minor: Int
    }

    /// Add one only with the record of its measurement in PRD #54.
    static let measuredVersions: [Version] = []

    static func isMeasured(_ version: OperatingSystemVersion, in measured: [Version] = measuredVersions) -> Bool {
        measured.contains(Version(major: version.majorVersion, minor: version.minorVersion))
    }

    /// Nil when `event` is not the one that opens an app: then nothing is known.
    static func openedAtLogin(_ event: NSAppleEventDescriptor?) -> Bool? {
        guard let event, event.eventClass == AEEventClass(kCoreEventClass), event.eventID == AEEventID(kAEOpenApplication)
        else { return nil }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }
}
