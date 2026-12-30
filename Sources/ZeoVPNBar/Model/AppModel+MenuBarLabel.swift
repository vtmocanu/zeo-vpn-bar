import ProfileStore
import VPNCore

extension AppModel {
    /// The labels the user chose, by profile.
    var storedMenuBarLabels: [ProfileID: String] {
        localPreferences?.menuBarLabels(for: profiles.map(\.id)) ?? [:]
    }

    /// Stores one profile's label; nil goes back to the default. Returns why
    /// it was refused, if it was.
    func setMenuBarLabel(_ text: String?, for profileID: ProfileID) async -> UIMessage? {
        await changeLocalPreferences { try await $0.setMenuBarLabel(text, for: profileID) }
    }
}
