/// An on/off setting of the app itself, in the `app` object of the local
/// preferences file. The raw value is the key.
public enum AppPreference: String, CaseIterable, Sendable {
    case notifyWhenNeeded
    case notifyWhenEnded
    case notifyWhenReconnected
    case notifyBeforeCertificateExpires
    case notifyWhenCheckFails
    case showProfileNamesInNotifications
    case playSoundWhenDropped
    case playSoundWhenConnected
    case confirmQuitWhileConnected
    case showMenuBarLetters

    public var defaultValue: Bool {
        switch self {
        case .notifyWhenNeeded, .notifyWhenEnded, .notifyWhenReconnected, .notifyBeforeCertificateExpires,
             .notifyWhenCheckFails, .playSoundWhenDropped, .playSoundWhenConnected, .confirmQuitWhileConnected, .showMenuBarLetters:
            return true
        // Notifications show on the lock screen and in screen shares.
        case .showProfileNamesInNotifications: return false
        }
    }
}
