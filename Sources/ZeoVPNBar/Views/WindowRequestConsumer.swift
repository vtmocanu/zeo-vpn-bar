import SwiftUI

/// Hands each window request to the view once: one made before the view
/// appeared, one made while it shows, and one that waited for the editor.
struct WindowRequestConsumer: ViewModifier {
    let model: AppModel
    let editorIsOpen: Bool
    let show: (WindowRequest) -> Void

    func body(content: Content) -> some View {
        content
            .onChange(of: model.windowRequest, initial: true) { take() }
            .onChange(of: editorIsOpen) { take() }
    }

    private func take() {
        if let request = model.takeWindowRequest(editorIsOpen: editorIsOpen) { show(request) }
    }
}
