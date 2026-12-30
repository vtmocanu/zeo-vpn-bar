import AppKit
import SwiftUI
import VPNCore
import VPNRuntime

/// Lies behind a profile page's status card, which has the state, the prompt
/// and the failure. It answers whether the user can see that card right now.
struct ProfilePageProbe: NSViewRepresentable {
    let model: AppModel
    let profileID: ProfileID
    /// The state the card is drawn for.
    let state: ProfileRuntimeState

    final class CardView: NSView {
        var content: (profileID: ProfileID, state: ProfileRuntimeState)?
        weak var model: AppModel?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window != nil { model?.profilePage = self }
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        /// What the card shows, only if all of it is in sight.
        var shown: (profileID: ProfileID, state: ProfileRuntimeState)? {
            guard let window, !isHiddenOrHasHiddenAncestor else { return nil }
            let conditions = Conditions(
                appIsActive: NSApp?.isActive == true, windowIsKey: window.isKeyWindow,
                windowIsVisible: window.occlusionState.contains(.visible), hasSheet: window.attachedSheet != nil,
                card: bounds, visiblePart: visibleRect
            )
            return conditions.areMet ? content : nil
        }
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
        view.content = (profileID, state)
        return view
    }

    func updateNSView(_ view: CardView, context: Context) {
        view.model = model
        view.content = (profileID, state)
    }
}
