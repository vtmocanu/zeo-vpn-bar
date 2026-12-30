import AppKit
import SwiftUI

/// Colours that keep small text readable on light and dark backgrounds.
enum StatusColor {
    static let good = adaptive(light: 0x1A7F45, dark: 0x4CC47C)
    static let warning = adaptive(light: 0x8A4A00, dark: 0xF0AD4E)
    static let bad = adaptive(light: 0xB3261E, dark: 0xFF7B72)
    static let working = adaptive(light: 0x0B63CE, dark: 0x6CB2FF)

    private static func adaptive(light: Int, dark: Int) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(
                srgbRed: CGFloat(value >> 16 & 0xFF) / 255,
                green: CGFloat(value >> 8 & 0xFF) / 255,
                blue: CGFloat(value & 0xFF) / 255,
                alpha: 1
            )
        })
    }
}

extension ProfileStatusDisplay.Mark {
    var color: Color {
        switch self {
        case .off: return .secondary
        case .working: return StatusColor.working
        case .needsUser: return StatusColor.warning
        case .connected, .recovering: return StatusColor.good
        case .failed: return StatusColor.bad
        }
    }
}

/// A profile's status mark. Every kind has its own shape: outline, dashed
/// ring, diamond, filled circle, dashed ring with a centre, and cross.
struct StatusMarkView: View {
    let mark: ProfileStatusDisplay.Mark
    /// Replaces the mark's colour, for a selected row.
    var color: Color?

    var body: some View {
        shape
            .foregroundStyle(color ?? mark.color)
            .frame(width: 10, height: 10)
            .accessibilityHidden(true)
    }

    @ViewBuilder
    private var shape: some View {
        switch mark {
        case .off:
            Circle().strokeBorder(lineWidth: 2)
        case .working:
            dashedRing
        case .needsUser:
            RoundedRectangle(cornerRadius: 1.5).rotation(.degrees(45)).scale(0.85)
        case .connected:
            Circle()
        case .recovering:
            dashedRing.overlay { Circle().scale(0.35) }
        case .failed:
            Path { path in
                path.move(to: CGPoint(x: 1.5, y: 1.5))
                path.addLine(to: CGPoint(x: 8.5, y: 8.5))
                path.move(to: CGPoint(x: 8.5, y: 1.5))
                path.addLine(to: CGPoint(x: 1.5, y: 8.5))
            }
            .stroke(style: StrokeStyle(lineWidth: 2.2, lineCap: .round))
        }
    }

    private var dashedRing: some View {
        Circle().strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [3, 2]))
    }
}
