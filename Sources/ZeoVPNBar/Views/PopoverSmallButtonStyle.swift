import SwiftUI

/// The popover's small buttons. The popover is translucent, so their text has
/// the colour of all other text, and a shape behind it says that it is a
/// button. A chevron marks those that open the main window.
struct PopoverSmallButtonStyle: ButtonStyle {
    var opensWindow = true

    func makeBody(configuration: Configuration) -> some View {
        Content(configuration: configuration, opensWindow: opensWindow)
    }

    /// How strong the shape is, as a part of the text's colour. It takes
    /// contrast from the text, so it stays weak.
    static func fill(isPressed: Bool, isHovered: Bool) -> Double { isPressed ? 0.14 : isHovered ? 0.1 : 0.06 }

    private struct Content: View {
        let configuration: Configuration
        let opensWindow: Bool
        @State private var isHovered = false
        @Environment(\.colorSchemeContrast) private var contrast

        private static let inset: CGFloat = 7

        var body: some View {
            let shape = RoundedRectangle(cornerRadius: 5)
            HStack(spacing: 4) {
                configuration.label
                if opensWindow {
                    Image(systemName: "chevron.right")
                        .imageScale(.small)
                        .accessibilityHidden(true)
                }
            }
            .font(.caption)
            .foregroundStyle(.primary)
            .padding(.horizontal, Self.inset)
            .padding(.vertical, 3)
            .background {
                shape.fill(.primary.opacity(PopoverSmallButtonStyle.fill(isPressed: configuration.isPressed, isHovered: isHovered)))
                if contrast == .increased { shape.strokeBorder(.primary) }
            }
            .contentShape([.interaction, .focusEffect], shape)
            .onHover { isHovered = $0 }
            // The text, not the shape, lines up with the text around it.
            .padding(.leading, -Self.inset)
        }
    }
}
