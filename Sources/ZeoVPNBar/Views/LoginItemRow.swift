import SwiftUI

/// The first row of the Settings page's General group.
struct LoginItemRow: View {
    let model: AppModel

    var body: some View {
        let display = model.loginItemDisplay
        Divider()
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: LoginItemDisplay.title)
                    .accessibilityHidden(true)
                if let note = display.note {
                    Text(verbatim: note)
                        .font(.caption)
                        .foregroundStyle(StatusColor.quiet)
                }
                if let problem = display.problem {
                    Text(verbatim: problem)
                        .font(.caption)
                        .foregroundStyle(StatusColor.bad)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            if display.offersSystemSettings {
                Button("Open System Settings…") { model.openLoginItemSettings() }
            }
            // Follows what macOS reports, also after a failed change.
            Toggle(isOn: Binding(get: { display.isOn }, set: { value in Task { await model.setOpensAtLogin(value) } })) {
                Text(verbatim: LoginItemDisplay.title)
            }
            .labelsHidden()
            .disabled(!display.canChange)
        }
        .settingsRow()
        .task { await model.refreshLoginItem() }
    }
}
