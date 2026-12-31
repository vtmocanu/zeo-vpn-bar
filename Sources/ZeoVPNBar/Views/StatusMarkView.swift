import AppKit
import SwiftUI

/// Colours that keep small text readable on light and dark backgrounds.
enum StatusColor {
    static let good = adaptive(light: 0x166B3A, dark: 0x4CC47C)
    static let warning = adaptive(light: 0x8A4A00, dark: 0xF0AD4E)
    static let bad = adaptive(light: 0xB3261E, dark: 0xFF7B72)
    static let working = adaptive(light: 0x0B63CE, dark: 0x6CB2FF)
    /// For notes and captions: the system's grey is too pale at their size.
    static let quiet = adaptive(light: 0x636368, dark: 0xA9A9AE, highContrastLight: 0x3F3F44, highContrastDark: 0xD2D2D7)

    /// The other two are for "Increase contrast".
    private static func adaptive(light: Int, dark: Int, highContrastLight: Int? = nil, highContrastDark: Int? = nil) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let value = switch appearance.bestMatch(from: [
                .aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua,
            ]) {
            case .darkAqua: dark
            case .accessibilityHighContrastAqua: highContrastLight ?? light
            case .accessibilityHighContrastDarkAqua: highContrastDark ?? dark
            default: light
            }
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
        case .off: return StatusColor.quiet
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
