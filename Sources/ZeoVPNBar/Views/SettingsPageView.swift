import ProfileStore
import SwiftUI
import VPNCore

/// The app's own settings, kept on this Mac. The main window scrolls it.
struct SettingsPageView: View {
    let model: AppModel
    @State private var failure: UIMessage?
    @Environment(ShownModel.self) private var shown: ShownModel?

    var body: some View {
        let display = SettingsDisplay(preferences: model.localPreferences, permission: model.notifications.permission, isSoundOff: model.notifications.isSoundOff)
        VStack(alignment: .leading, spacing: 20) {
            Text("Settings")
                .font(.title.bold())
                .accessibilityAddTraits(.isHeader)
            if let failure {
                Text(verbatim: SettingsDisplay.saveProblem(failure))
                    .foregroundStyle(StatusColor.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
            SettingsGroup("General") {
                LoginItemRow(model: model)
                rows(display.general, display)
            }
            SettingsGroup("Notify me when") {
                rows(display.notifications, display)
                if let permission = display.permission { permissionRow(permission) }
            }
            SettingsGroup("Sounds") {
                rows(display.sounds, display)
                permissionRow(display.isSoundOff
                    ? .init(text: SettingsDisplay.soundIsOff, offersSystemSettings: true)
                    : .init(text: SettingsDisplay.soundsNote, offersSystemSettings: false))
            }
            SettingsGroup("Checks") { newCheckSchedule(display) }
            SettingsGroup("Command line") { commandLine }
            if let shown { DemoSettingsGroup(shown: shown) }
            Text(verbatim: "Zeo VPN Bar " + AppVersion.current)
                .font(.caption)
                .foregroundStyle(StatusColor.quiet)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .task { await model.notifications.refreshPermission() }
    }

    private func rows(_ rows: [SettingsDisplay.Row], _ display: SettingsDisplay) -> some View {
        ForEach(rows) { row in
            Divider()
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: row.title)
                    if let note = row.note { caption(note) }
                }
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityHidden(true)
                Spacer(minLength: 0)
                // Follows the stored value, also after a failed change.
                Toggle(isOn: Binding(get: { row.isOn }, set: { change(row.preference, to: $0) })) {
                    Text(verbatim: row.title)
                }
                .labelsHidden()
                .accessibilityHint(Text(verbatim: row.note ?? ""))
                .disabled(!display.canChange)
            }
            .settingsRow()
        }
    }

    @ViewBuilder
    private func permissionRow(_ permission: SettingsDisplay.PermissionNote) -> some View {
        Divider()
        HStack(spacing: 16) {
            Text(verbatim: permission.text)
                .font(.callout)
                .foregroundStyle(permission.offersSystemSettings ? StatusColor.warning : StatusColor.quiet)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            if permission.offersSystemSettings {
                NotificationSettingsButton(actions: model.dependencies.systemActions)
            }
        }
        .settingsRow()
    }

    @ViewBuilder
    private func newCheckSchedule(_ display: SettingsDisplay) -> some View {
        Divider()
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: SettingsDisplay.newCheckScheduleTitle)
                caption(SettingsDisplay.newCheckScheduleNote)
            }
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityHidden(true)
            Spacer(minLength: 0)
            // Follows the stored value, also after a failed change.
            Picker(selection: Binding(get: { display.newCheckSchedule }, set: { schedule in
                Task { failure = await model.setNewCheckSchedule(schedule) }
            })) {
                CheckScheduleChoices()
            } label: {
                Text(verbatim: SettingsDisplay.newCheckScheduleTitle)
            }
            .labelsHidden()
            .fixedSize()
            .accessibilityHint(Text(verbatim: SettingsDisplay.newCheckScheduleNote))
            .disabled(!display.canChange)
        }
        .settingsRow()
    }

    @ViewBuilder
    private var commandLine: some View {
        Divider()
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: SettingsDisplay.toolSummary)
            Text(verbatim: SettingsDisplay.toolPath)
                .font(.caption.monospaced())
                .foregroundStyle(StatusColor.quiet)
                .textSelection(.enabled)
        }
        .fixedSize(horizontal: false, vertical: true)
        .settingsRow()
    }

    private func caption(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(StatusColor.quiet)
    }

    private func change(_ preference: AppPreference, to value: Bool) {
        Task { failure = await model.setAppPreference(preference, to: value) }
    }
}

/// A titled group of settings with a border.
struct SettingsGroup<Content: View>: View {
    let title: String
    let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(verbatim: title)
                .textCase(.uppercase)
                .font(.caption.weight(.semibold))
                .foregroundStyle(StatusColor.quiet)
                .accessibilityAddTraits(.isHeader)
                .padding(.horizontal, 18)
                .padding(.top, 14)
                .padding(.bottom, 8)
            content
        }
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator))
        .accessibilityElement(children: .contain)
    }
}

extension View {
    func settingsRow() -> some View {
        padding(.horizontal, 18).padding(.vertical, 12)
    }
}
