import AppKit
import SwiftUI

/// The status item: a shield whose mark says whether anything needs the user,
/// then the letters of the profiles that are up or on their way.
struct MenuBarLabel: View {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let display = model.menuBarIcon
        Image(nsImage: MenuBarIcon.image(display))
            .accessibilityLabel(Text(verbatim: display.summary))
            // The one view that exists before any window was ever opened.
            .onChange(of: model.opensMainWindow, initial: true) {
                guard model.opensMainWindow else { return }
                model.opensMainWindow = false
                NSApp.activate()
                openWindow(id: MainWindow.id)
                MainWindow.bringForward()
            }
            .onChange(of: model.reopensMainWindow, initial: true) {
                guard model.reopensMainWindow else { return }
                model.reopensMainWindow = false
                openWindow(id: MainWindow.id)
                // Gives the window the keyboard only if the app becomes active.
                MainWindow.bringForward()
            }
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

    /// The shield stays at the leading edge, so it does not move inside the
    /// image when letters come and go. Without letters this is the shield alone.
    static func image(_ display: MenuBarIconDisplay) -> NSImage {
        let shield = image(display.kind)
        guard !display.labels.isEmpty else { return shield }
        var badges = display.labels.labels.map { Badge($0.text, isSolid: $0.isSolid) }
        if display.labels.overflow > 0 { badges.append(Badge("+\(display.labels.overflow)", isSolid: nil)) }

        let height = max(shield.size.height, Badge.height)
        var x = shield.size.width + 4
        let placed = badges.map { badge in
            defer { x += badge.width + 2 }
            return (badge, NSRect(x: x, y: (height - Badge.height) / 2, width: badge.width, height: Badge.height))
        }
        return template(NSSize(width: x - 2, height: height)) {
            shield.draw(in: NSRect(x: 0, y: (height - shield.size.height) / 2, width: shield.size.width, height: shield.size.height))
            for (badge, bounds) in placed { badge.draw(in: bounds) }
        }
    }

    /// One letter as the icon draws it.
    static func badge(_ text: String, isSolid: Bool = true) -> NSImage {
        let badge = Badge(text, isSolid: isSolid)
        return template(NSSize(width: badge.width, height: Badge.height)) {
            badge.draw(in: NSRect(x: 0, y: 0, width: badge.width, height: Badge.height))
        }
    }

    private static func template(_ size: NSSize, _ draw: @escaping () -> Void) -> NSImage {
        let image = NSImage(size: size, flipped: false) { _ in
            draw()
            return true
        }
        image.isTemplate = true
        return image
    }

    /// A letter in a box: solid with the letter cut out, or a dashed outline.
    /// The overflow count has no box.
    private struct Badge {
        static let height: CGFloat = 16
        private static let widest: CGFloat = 25
        private static let padding: CGFloat = 2

        let width: CGFloat
        private let text: NSAttributedString
        private let isSolid: Bool?

        /// `isSolid` is nil for text without a box.
        init(_ string: String, isSolid: Bool?) {
            func styled(_ size: CGFloat) -> NSAttributedString {
                NSAttributedString(string: string, attributes: [
                    .font: NSFont.systemFont(ofSize: size, weight: .bold), .foregroundColor: NSColor.black,
                ])
            }
            let padding = isSolid == nil ? 0 : Self.padding
            let room = Self.widest - 2 * padding
            // Some scripts have letters several times as wide as they are high.
            let natural = styled(11)
            let fitting = natural.size().width > room ? styled(11 * room / natural.size().width) : natural
            text = fitting
            self.isSolid = isSolid
            let needed = min(fitting.size().width.rounded(.up) + 2 * padding, Self.widest)
            width = isSolid == nil ? needed : max(needed, 16)
        }

        func draw(in bounds: NSRect) {
            guard let context = NSGraphicsContext.current?.cgContext else { return }
            context.saveGState()
            defer { context.restoreGState() }
            // Stacked accents must not leave the box.
            context.clip(to: bounds)
            context.beginTransparencyLayer(auxiliaryInfo: nil)
            defer { context.endTransparencyLayer() }
            NSColor.black.set()
            switch isSolid {
            case true?:
                NSBezierPath(roundedRect: bounds, xRadius: 4, yRadius: 4).fill()
                context.setBlendMode(.destinationOut)
            case false?:
                let outline = NSBezierPath(roundedRect: bounds.insetBy(dx: 0.75, dy: 0.75), xRadius: 3.25, yRadius: 3.25)
                outline.lineWidth = 1.5
                outline.setLineDash([3, 2], count: 2, phase: 0)
                outline.stroke()
            case nil:
                break
            }
            let size = text.size()
            text.draw(at: NSPoint(x: bounds.midX - size.width / 2, y: bounds.midY - size.height / 2))
        }
    }
}
