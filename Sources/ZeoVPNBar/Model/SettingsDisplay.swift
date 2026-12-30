import Foundation
import ProfileStore
import VPNCore

/// The Settings page's content.
struct SettingsDisplay: Equatable {
    struct Row: Equatable, Identifiable {
        let preference: AppPreference
        let title: String
        var note: String?
        let isOn: Bool
        var id: AppPreference { preference }
    }

    /// What macOS allows, where the user should know.
    struct PermissionNote: Equatable {
        let text: String
        /// Only the user can change it, in System Settings.
        let offersSystemSettings: Bool
    }

    let general: [Row]
    let notifications: [Row]
    let sounds: [Row]
    /// The user turned the app's sounds off in System Settings.
    let isSoundOff: Bool
    let newCheckSchedule: CheckDefinition.Schedule?
    let permission: PermissionNote?
    /// False until the settings were read: a checkbox must not show a guess.
    let canChange: Bool

    init(preferences: LocalPreferences?, permission: NotificationPermission, isSoundOff: Bool = false) {
        func row(_ preference: AppPreference, _ title: String, _ note: String? = nil) -> Row {
            Row(preference: preference, title: title, note: note, isOn: preferences?.isOn(preference) ?? preference.defaultValue)
        }
        general = [
            row(.showMenuBarLetters, "Show a letter for each connected VPN in the menu bar",
                "Off shows the shield alone."),
            row(.confirmQuitWhileConnected, "Ask before quitting while a VPN is connected",
                "Quitting disconnects every VPN."),
        ]
        #if ZEOVPN_ROUTE_SLICE
        let endedNote: String? = "Also when a part of a VPN may go outside it, because of a local network with the same addresses."
        #else
        let endedNote: String? = nil
        #endif
        notifications = [
            row(.notifyWhenNeeded, "A VPN needs me to sign in"),
            row(.notifyWhenEnded, "A VPN drops or fails to connect", endedNote),
            row(.notifyWhenReconnected, "A VPN reconnects by itself"),
            row(.notifyBeforeCertificateExpires, "A client certificate expires soon"),
            row(.notifyWhenCheckFails, "A check starts failing", "Only for checks that have this option."),
            row(.showProfileNamesInNotifications, "Show profile names in notifications",
                "Notifications can show on the lock screen and while you share your screen."),
        ]
        sounds = [
            row(.playSoundWhenDropped, "Play a sound when a VPN drops"),
            row(.playSoundWhenConnected, "Play a sound when a VPN connects"),
        ]
        // Without the permission the note about it says this too.
        self.isSoundOff = isSoundOff && permission == .allowed
        newCheckSchedule = preferences?.newCheckSchedule
        self.permission = switch permission {
        case .allowed: nil
        case .notAsked: .init(text: "macOS asks for your permission when the first notification is due. Until then no sound is played.", offersSystemSettings: false)
        case .denied: .init(text: "Notifications for Zeo VPN Bar are turned off in System Settings, so none are shown and no sound is played.", offersSystemSettings: true)
        }
        canChange = preferences != nil
    }

    /// Only a refusal by the preferences came before anything was written.
    /// After any other failure the new value can be on disk.
    static func saveProblem(_ failure: UIMessage) -> String {
        if case .localPreferences = failure { return "The setting was not saved. " + failure.text }
        return "Saving the setting could not be confirmed. Look at the page, and set it again. " + failure.text
    }

    static let soundsNote = "Sounds follow macOS notification and Focus settings."
    static let soundIsOff = "Sounds for Zeo VPN Bar are turned off in System Settings, so none are played."
    static let newCheckScheduleTitle = "Schedule for new checks"
    static let newCheckScheduleNote = "Each check can have another. The checks you already have keep theirs."
    static let toolSummary = "The zeovpn tool: status, logs, connect, disconnect, add or show a profile, install, remove or resume the helper, quit"
    static let toolPath = "ZeoVPNBar.app/Contents/Helpers/zeovpn"
    static let notificationSettings = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!
}
