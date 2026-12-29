import AppKit
import SwiftUI

/// The status item: a shield whose mark says whether anything needs the user.
struct MenuBarLabel: View {
    let model: AppModel

    var body: some View {
        let display = model.menuBarIcon
        Image(nsImage: MenuBarIcon.image(display.kind))
            .accessibilityLabel(Text(verbatim: display.summary))
    }
}

/// Template images, so the menu bar draws them for its light, dark and tinted
/// appearances.
@MainActor
enum MenuBarIcon {
    static func symbolName(_ kind: MenuBarIconDisplay.Kind) -> String {
        switch kind {
        case .idle: return "shield"
        case .connected: return "checkmark.shield"
        case .needsAttention: return "exclamationmark.shield"
        case .failed: return "xmark.shield"
        }
    }

    static func image(_ kind: MenuBarIconDisplay.Kind) -> NSImage {
        let configuration = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)
        let symbol = NSImage(systemSymbolName: symbolName(kind), accessibilityDescription: nil)?
            .withSymbolConfiguration(configuration) ?? NSImage()
        guard kind == .idle else {
            symbol.isTemplate = true
            return symbol
        }
        let dimmed = NSImage(size: symbol.size, flipped: false) { bounds in
            symbol.draw(in: bounds, from: .zero, operation: .sourceOver, fraction: 0.55)
            return true
        }
        dimmed.isTemplate = true
        return dimmed
    }
}
