import AppControl

/// `zeovpn quit` (PRD #19): the menu's Quit, from the command line.
extension AppModel {
    /// Answers first, then quits through the same terminate path as the
    /// menu, so waiting commands and follows end as they do for the menu's
    /// Quit. The server calls `unsubscribe` once the answer frame has been
    /// written, so the terminate is requested only after the tool has its
    /// answer. A request while a quit is pending joins it.
    func controlQuit() -> ControlAnswer {
        guard !controlQuitRequested else { return ControlAnswer(frames: [.quitAccepted]) }
        controlQuitRequested = true
        return ControlAnswer(frames: [.quitAccepted], unsubscribe: { [weak self] in
            Task { @MainActor in self?.terminateApp() }
        })
    }
}
