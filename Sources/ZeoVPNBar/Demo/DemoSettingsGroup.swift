import SwiftUI

/// The switch for the examples, and the only place that says anything about
/// the user's own VPNs while they are not shown: how many, never which.
struct DemoSettingsGroup: View {
    let shown: ShownModel

    var body: some View {
        SettingsGroup("Demo") {
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: DemoText.title)
                        caption(DemoText.note)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityHidden(true)
                    Spacer(minLength: 0)
                    Toggle(isOn: Binding(get: { shown.phase != .off }, set: { change(to: $0) })) {
                        Text(verbatim: DemoText.title)
                    }
                    .labelsHidden()
                    .accessibilityHint(Text(verbatim: DemoText.note))
                    .disabled(shown.phase == .turningOn)
                }
                if shown.phase == .on { caption(DemoText.whileOn) }
                ForEach(DemoText.trouble(shown.ownTrouble), id: \.self) { warning($0) }
                if let problem = shown.problem { warning(DemoText.problem(problem)) }
            }
            .settingsRow()
        }
    }

    private func caption(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.caption)
            .foregroundStyle(StatusColor.quiet)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func warning(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.callout)
            .foregroundStyle(StatusColor.warning)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func change(to isOn: Bool) {
        if isOn { Task { await shown.turnOn() } } else { shown.turnOff() }
    }
}

enum DemoText {
    static let title = "Show example VPNs"
    static let note = "For screenshots. The app shows invented VPNs and checks instead of yours. Yours stay connected."
    static let whileOn = "Your own VPNs are not shown. Notifications about them wait until you turn this off."

    static func trouble(_ trouble: NotificationPlanner.Trouble) -> [String] {
        var lines: [String] = []
        switch trouble.needUser {
        case 0: break
        case 1: lines.append("One of your own VPNs needs you.")
        case let count: lines.append("\(count) of your own VPNs need you.")
        }
        switch trouble.disconnected {
        case 0: break
        case 1: lines.append("One of your own VPNs disconnected.")
        case let count: lines.append("\(count) of your own VPNs disconnected.")
        }
        return lines
    }

    static func problem(_ problem: ShownModel.Problem) -> String {
        switch problem {
        case .notifications: "Could not clear the notifications. Try again."
        case .openForm: "Close the open form first, then try again."
        case .examples: "Could not prepare the examples. Try again."
        }
    }
}
