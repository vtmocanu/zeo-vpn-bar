import AppKit
import SwiftUI
import Testing

/// Draws a view into a picture file as a window in front would show it. The
/// window itself never appears.
@MainActor
enum PictureWindow {
    /// Without the four `@objc` answers a switch that is on comes out grey.
    private final class FrontWindow: NSWindow {
        override var isKeyWindow: Bool { true }
        override var isMainWindow: Bool { true }
        @objc(hasKeyAppearance) var drawsAsKey: Bool { true }
        @objc(hasMainAppearance) var drawsAsMain: Bool { true }
        @objc(_hasActiveAppearance) var drawsAsActive: Bool { true }
        @objc(_hasActiveControls) var drawsActiveControls: Bool { true }
    }

    /// Writes `NAME-light.png` and `NAME-dark.png` to the folder of pictures.
    /// Every round calls `prepare`, then waits for `ready`. In a sidebar the
    /// grey ring of a profile that is off comes out white, so show none there.
    static func write(
        _ view: some View, _ name: String, prepare: () -> Void = {}, until ready: @escaping @MainActor () -> Bool = { true }
    ) async throws {
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            let data = try await draw(view, appearance, prepare: prepare, until: ready)
            let suffix = appearance == .darkAqua ? "dark" : "light"
            try data.write(to: URL(fileURLWithPath: try #require(renderDirectory)).appendingPathComponent("\(name)-\(suffix).png"))
        }
    }

    private static func draw(
        _ view: some View, _ appearance: NSAppearance.Name, prepare: () -> Void, until ready: @escaping @MainActor () -> Bool
    ) async throws -> Data {
        // The sidebar's own text colours need the screen behind them and come out
        // black or white here, so the plain ones take their place.
        let plain = view.foregroundStyle(
            Color(nsColor: .labelColor), Color(nsColor: .secondaryLabelColor), Color(nsColor: .tertiaryLabelColor)
        )
        let host = NSHostingView(rootView: plain.background(Color(nsColor: .windowBackgroundColor)).environment(\.controlActiveState, .key))
        let window = FrontWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: appearance)
        window.contentView = host
        window.setContentSize(host.fittingSize)
        defer { window.close() }
        prepare()
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return ready() })
        try await Task.sleep(for: .milliseconds(500))
        // The selected row's own background comes out black outside a screen.
        // A plain one in the same colour takes its place.
        for table in tables(in: host) where table.selectedRow >= 0 {
            let row = table.selectedRow
            table.selectionHighlightStyle = .none
            guard let view = table.rowView(atRow: row, makeIfNecessary: false) else { continue }
            let box = NSBox(frame: view.bounds.insetBy(dx: 10, dy: 0))
            box.boxType = .custom
            box.borderWidth = 0
            box.cornerRadius = 8
            box.fillColor = .unemphasizedSelectedContentBackgroundColor
            view.addSubview(box, positioned: .below, relativeTo: nil)
        }
        host.layoutSubtreeIfNeeded()
        let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        return try #require(bitmap.representation(using: .png, properties: [:]))
    }

    private static func tables(in view: NSView) -> [NSTableView] {
        (view as? NSTableView).map { [$0] } ?? view.subviews.flatMap(tables)
    }
}
