import SwiftUI
import VPNCore

/// The first-run page, with the helper's controls in its first step.
struct SetupView: View {
    let model: AppModel
    /// Opens the editor with the chosen protocol.
    let add: (OpenConnectProtocol) -> Void
    var importOpenVPN: () -> Void = {}

    var body: some View {
        let display = SetupDisplay(helperStatus: model.helperStatus)
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                StatusBanners(model: model)
                VStack(alignment: .leading, spacing: 8) {
                    Image(systemName: "checkmark.shield")
                        .font(.largeTitle)
                        .accessibilityHidden(true)
                    Text(verbatim: SetupDisplay.title)
                        .font(.largeTitle.bold())
                        .accessibilityAddTraits(.isHeader)
                    Text(verbatim: SetupDisplay.introduction)
                        .foregroundStyle(StatusColor.quiet)
                }
                SetupStepCard(step: display.helper) {
                    HelperControls(model: model, actions: display.helperActions)
                        .controlSize(display.helper.state == .done ? .small : .regular)
                }
                SetupStepCard(step: display.addVPN) {
                    VStack(alignment: .leading, spacing: 12) {
                        choices
                        Text(verbatim: SetupDisplay.storage)
                            .font(.caption)
                            .foregroundStyle(StatusColor.quiet)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                SetupStepCard(step: display.connect) {}
            }
            .frame(maxWidth: 680, alignment: .leading)
            .padding(24)
            .frame(maxWidth: .infinity)
        }
    }

    /// As many columns as fit.
    private var choices: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 10, alignment: .top)], alignment: .leading, spacing: 10) {
            ForEach(SetupChoice.allCases, id: \.self) { choice in
                SetupChoiceButton(choice: choice, importsOpenVPN: model.importsOpenVPN) {
                    if let preset = choice.preset { add(preset) } else { importOpenVPN() }
                }
                .disabled((choice.preset == nil && !model.importsOpenVPN) || model.profileEditingBlock != nil)
            }
        }
    }
}

/// One numbered step. The border and the number carry the state as well as
/// the colour does, and the label says it in words.
struct SetupStepCard<Content: View>: View {
    let step: SetupDisplay.Step
    @ViewBuilder let content: Content

    var body: some View {
        HStack(alignment: .top, spacing: 14) {
            mark
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    Text(verbatim: step.title)
                        .font(.headline)
                        .foregroundStyle(step.state == .current || step.state == .done ? Color.primary : StatusColor.quiet)
                    Spacer(minLength: 12)
                    if step.state == .done {
                        Text(step.number == 1 ? "Ready" : "Done")
                            .font(.callout.weight(.semibold))
                            .foregroundStyle(StatusColor.good)
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(Text(verbatim: step.accessibilityLabel))
                .accessibilityAddTraits(.isHeader)
                Text(verbatim: step.text)
                    .foregroundStyle(StatusColor.quiet)
                    .fixedSize(horizontal: false, vertical: true)
                content
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay {
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(border, lineWidth: step.state == .current ? 2 : 1)
        }
        .accessibilityElement(children: .contain)
    }

    private var border: AnyShapeStyle {
        switch step.state {
        case .done: return AnyShapeStyle(StatusColor.good.opacity(0.4))
        case .current: return AnyShapeStyle(StatusColor.working)
        case .upcoming, .unavailable: return AnyShapeStyle(.separator)
        }
    }

    private var mark: some View {
        Group {
            switch step.state {
            case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(StatusColor.good)
            case .current: Image(systemName: "\(step.number).circle.fill").foregroundStyle(StatusColor.working)
            case .upcoming, .unavailable: Image(systemName: "\(step.number).circle").foregroundStyle(StatusColor.quiet)
            }
        }
        .font(.title)
        .accessibilityHidden(true)
    }
}

struct SetupChoiceButton: View {
    let choice: SetupChoice
    var importsOpenVPN = false
    let choose: () -> Void

    var body: some View {
        Button(action: choose) {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: choice.title)
                    .fontWeight(.semibold)
                Text(verbatim: text)
                    .font(.caption)
                    .foregroundStyle(StatusColor.quiet)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, minHeight: 56, alignment: .topLeading)
            .padding(12)
            .contentShape(RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.separator))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(verbatim: choice.title))
        .accessibilityValue(Text(verbatim: text))
    }

    private var text: String {
        if #available(macOS 15, *) { return choice.text(importsCertificates: true, importsOpenVPN: importsOpenVPN) }
        return choice.text(importsCertificates: false, importsOpenVPN: importsOpenVPN)
    }
}
