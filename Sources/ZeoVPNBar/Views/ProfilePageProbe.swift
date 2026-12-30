import AppKit
import SwiftUI
import VPNCore
import VPNRuntime

/// Lies behind a part of a page and answers whether the user can see all of
/// that part right now.
class SightView: NSView {
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    var isInSight: Bool {
        guard let window, !isHiddenOrHasHiddenAncestor else { return false }
        return ProfilePageProbe.Conditions(
            appIsActive: NSApp?.isActive == true, windowIsKey: window.isKeyWindow,
            windowIsVisible: window.occlusionState.contains(.visible), hasSheet: window.attachedSheet != nil,
            card: bounds, visiblePart: visibleRect
        ).areMet
    }
}

/// Lies behind a profile page's status card, which has the state, the prompt
/// and the failure. It answers whether the user can see that card right now.
struct ProfilePageProbe: NSViewRepresentable {
    /// What the card is drawn for.
    struct Content: Equatable {
        let profileID: ProfileID
        let state: ProfileRuntimeState
        /// Why automatic reconnect stopped, if the card says so.
        var stop: ReconnectStop?
        /// The card says that the engine is repairing the tunnel.
        var isRepairing = false
    }

    let model: AppModel
    let content: Content

    final class CardView: SightView {
        var content: Content?
        weak var model: AppModel?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window != nil { model?.profilePage = self }
        }

        /// What the card shows, only if all of it is in sight.
        var shown: Content? { isInSight ? content : nil }
    }

    struct Conditions {
        var appIsActive = true
        var windowIsKey = true
        /// AppKit's hint: false once no part of the window can be seen, as when
        /// it is covered or the screen is dark. A key window is in front, so
        /// a part is good enough.
        var windowIsVisible = true
        var hasSheet = false
        var card: NSRect
        var visiblePart: NSRect

        var areMet: Bool {
            appIsActive && windowIsKey && windowIsVisible && !hasSheet
                && !card.isEmpty && visiblePart.insetBy(dx: -1, dy: -1).contains(card)
        }
    }

    func makeNSView(context: Context) -> CardView {
        let view = CardView()
        view.model = model
        view.content = content
        return view
    }

    func updateNSView(_ view: CardView, context: Context) {
        view.model = model
        view.content = content
    }
}

/// Lies behind one row of the Checks page.
struct CheckRowProbe: NSViewRepresentable {
    let model: ChecksModel
    /// The result the row shows. Nil while it shows none.
    let run: ChecksModel.LastRun?

    class RowView: SightView {
        var run: ChecksModel.LastRun?
        weak var model: ChecksModel?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window != nil { model?.rows.add(self) }
        }

        var shown: ChecksModel.LastRun? { isInSight ? run : nil }
    }

    func makeNSView(context: Context) -> RowView {
        let view = RowView()
        updateNSView(view, context: context)
        return view
    }

    func updateNSView(_ view: RowView, context: Context) {
        view.model = model
        view.run = run
    }
}

/// Lies behind the page's warning that the client certificate expires.
struct CertificateWarningProbe: NSViewRepresentable {
    struct Content: Equatable {
        let profileID: ProfileID
        let certificate: ClientIdentityID?
        let warning: String
    }

    let model: AppModel
    let content: Content

    class LineView: SightView {
        var content: Content?
        weak var model: AppModel?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window != nil { model?.certificateLine = self }
        }

        var shown: Content? { isInSight ? content : nil }
    }

    func makeNSView(context: Context) -> LineView {
        let view = LineView()
        updateNSView(view, context: context)
        return view
    }

    func updateNSView(_ view: LineView, context: Context) {
        view.model = model
        view.content = content
    }
}
