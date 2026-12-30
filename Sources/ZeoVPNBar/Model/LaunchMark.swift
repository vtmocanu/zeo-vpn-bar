import CoreServices
import Foundation

/// Whether macOS says that it opened the app as a login item.
///
/// So far it is only reported (`zeovpn status --json`), to measure on a real
/// Mac whether the mark can be trusted. Nothing may act on it before that.
enum LaunchMark {
    /// Nil when `event` is not the one that opens an app: then nothing is known.
    static func openedAtLogin(_ event: NSAppleEventDescriptor?) -> Bool? {
        guard let event, event.eventClass == AEEventClass(kCoreEventClass), event.eventID == AEEventID(kAEOpenApplication)
        else { return nil }
        return event.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
    }
}
