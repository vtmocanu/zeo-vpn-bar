import AppKit
import Testing
@testable import ZeoVPNBarUI

@Suite("Small buttons of the popover")
@MainActor
struct PopoverSmallButtonTests {
    /// The popover's material lets the desktop through, so its shade is not
    /// one colour. This is about the shades down to a middle grey in the light
    /// appearance and up to a dark grey in the dark one.
    @Test("the text keeps 4.5 to 1 in every state, also where the desktop shines through", arguments: [
        (NSAppearance.Name.aqua, 0.63), (.darkAqua, 0.32),
    ])
    func contrast(appearance: NSAppearance.Name, backdrop: Double) throws {
        var resolved: NSColor?
        try #require(NSAppearance(named: appearance)).performAsCurrentDrawingAppearance { resolved = NSColor.labelColor.usingColorSpace(.sRGB) }
        let label = try #require(resolved)
        let (ink, strength) = (Double(label.redComponent), Double(label.alphaComponent))
        for (isPressed, isHovered) in [(false, false), (false, true), (true, true)] {
            let fill = PopoverSmallButtonStyle.fill(isPressed: isPressed, isHovered: isHovered) * strength
            let shape = backdrop * (1 - fill) + ink * fill
            let text = shape * (1 - strength) + ink * strength
            #expect(Self.ratio(shape, text) >= 4.5)
        }
    }

    private static func ratio(_ a: Double, _ b: Double) -> Double {
        let light = [a, b].map { $0 <= 0.04045 ? $0 / 12.92 : pow(($0 + 0.055) / 1.055, 2.4) }.sorted()
        return (light[1] + 0.05) / (light[0] + 0.05)
    }
}
