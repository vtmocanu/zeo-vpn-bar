import AppKit
import Foundation
import SwiftUI
import Testing
@testable import ZeoVPNBarUI

@Suite("Colours of texts")
@MainActor
struct StatusColorTests {
    @Test("every status colour keeps 4.5 to 1 on a window's background", arguments: [NSAppearance.Name.aqua, .darkAqua])
    func contrast(appearance: NSAppearance.Name) throws {
        for color in [StatusColor.good, StatusColor.warning, StatusColor.bad, StatusColor.working] {
            #expect(try Self.ratio(NSColor(color), .windowBackgroundColor, appearance) >= 4.5)
        }
    }

    @Test("control: the system's red and orange are too pale for a text in the light appearance")
    func systemColours() throws {
        for color in [NSColor.systemRed, .systemOrange] { #expect(try Self.ratio(color, .windowBackgroundColor, .aqua) < 4.5) }
    }

    @Test("no view gives a text one of the system's bright colours")
    func sources() throws {
        let views = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ZeoVPNBar/Views", isDirectory: true)
        let files = try FileManager.default.contentsOfDirectory(at: views, includingPropertiesForKeys: nil).filter { $0.pathExtension == "swift" }
        #expect(files.count > 20)
        let pale = try NSRegularExpression(pattern: #"foregroundStyle\((Color)?\.(red|orange|yellow|green|blue)\)"#)
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            #expect(pale.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) == nil, "\(file.lastPathComponent)")
        }
        for planted in ["Text(x).foregroundStyle(.red)", ".foregroundStyle(Color.orange)"] {
            #expect(pale.firstMatch(in: planted, range: NSRange(planted.startIndex..., in: planted)) != nil)
        }
    }

    private static func ratio(_ text: NSColor, _ background: NSColor, _ appearance: NSAppearance.Name) throws -> Double {
        var colours: [NSColor] = []
        try #require(NSAppearance(named: appearance)).performAsCurrentDrawingAppearance {
            colours = [text, background].compactMap { $0.usingColorSpace(.sRGB) }
        }
        try #require(colours.count == 2)
        let light = colours.map { colour in
            let parts = [colour.redComponent, colour.greenComponent, colour.blueComponent].map { part in
                part <= 0.04045 ? part / 12.92 : pow((part + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]
        }.sorted()
        return (light[1] + 0.05) / (light[0] + 0.05)
    }
}
