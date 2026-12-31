import AppKit
import SwiftUI
import VPNCore
import VPNRuntime

/// Slot names repeat across profiles and attempts, so typed text and the
/// Remember choice belong to this pair and are dropped when it changes.
struct CredentialPromptIdentity: Hashable {
    let profileID: ProfileID
    let attemptID: AttemptID
}

/// The main window's prompt: one secure field per prompted slot, each with its
/// own Submit. What is typed for the other slots stays.
struct CredentialPromptView: View {
    let model: AppModel
    let profileID: ProfileID
    let attemptID: AttemptID
    @State private var session: PromptSession
    @State private var window: PromptWindow
    @FocusState private var focus: CredentialSlotID?
    /// The field with the cursor; nil once the user has left it for something
    /// else. A field that was sent and went away still counts.
    @State private var typingIn: CredentialSlotID?

    init(model: AppModel, profileID: ProfileID, attemptID: AttemptID) {
        self.model = model
        self.profileID = profileID
        self.attemptID = attemptID
        let window = PromptWindow()
        let session = PromptSession(surface: .window) { window.endEditing() }
        session.show(.credentials(profileID, attemptID))
        _window = State(initialValue: window)
        _session = State(initialValue: session)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Enter credentials")
                .font(.headline)
            if let key = session.key {
                let slots = model.promptedSlots(profileID, of: attemptID)
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(slots, id: \.id.rawValue) { slot in
                        if let explanation = model.promptExplanation(profileID, of: attemptID, slot) {
                            Text(verbatim: explanation)
                                .foregroundStyle(StatusColor.quiet)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        SecretSlotEntryView(model: model, session: session, promptKey: key, slot: slot,
                                            displayed: Set(slots.map(\.id)), remembers: model.remembersByDefault(attemptID, slot),
                                            focus: $focus)
                    }
                }
                // Emptying makes new fields: nothing of the old ones is kept.
                .id(key)
                if let message = session.notice ?? session.result.refusal { refusalText(message) }
                Button("Cancel") { model.cancelTyped(from: key, in: session) }
            }
        }
        .background(PromptWindowReader(window: window))
        // Only here: fields that were emptied do not take the cursor again.
        .onAppear {
            session.show(.credentials(profileID, attemptID))
            model.watch(session)
        }
        // Not in onAppear: this view is not in its window yet then, and SwiftUI
        // sometimes drops the request, so the cursor stays where it was. The yield
        // lets other work of the main actor go first. Swift does not promise that
        // the window is there afterwards; in 64 test runs on a busy Mac it was.
        .task {
            await Task.yield()
            if !Task.isCancelled, focus == nil { focus = shownSlots.first }
        }
        .onChange(of: focus) { _, now in
            if now != nil || typingIn.map(shownSlots.contains) == true { typingIn = now }
        }
        .onChange(of: shownSlots) { _, left in
            if let typingIn, !left.contains(typingIn) { focus = left.first }
        }
        .onDisappear { session.show(nil) }
    }

    private var shownSlots: [CredentialSlotID] { model.promptedSlots(profileID, of: attemptID).map(\.id) }
}

private func refusalText(_ message: UIMessage) -> some View {
    Text(verbatim: message.text).foregroundStyle(StatusColor.bad)
}

/// Remember starts off unless this is a replacement, and is hidden for slots
/// that may not be remembered.
struct SecretSlotEntryView: View {
    let model: AppModel
    let session: PromptSession
    let promptKey: PromptSession.Key
    let slot: CredentialSlotDescriptor
    /// Every slot the prompt shows together with this one.
    let displayed: Set<CredentialSlotID>
    private let focus: FocusState<CredentialSlotID?>.Binding
    /// View-local; never stored in a model.
    @State private var entry = ""
    @State private var remember: Bool

    init(model: AppModel, session: PromptSession, promptKey: PromptSession.Key, slot: CredentialSlotDescriptor,
         displayed: Set<CredentialSlotID>, remembers: Bool, focus: FocusState<CredentialSlotID?>.Binding) {
        self.model = model
        self.session = session
        self.promptKey = promptKey
        self.slot = slot
        self.displayed = displayed
        self.focus = focus
        _remember = State(initialValue: remembers)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                SecureField(text: $entry) {
                    Text(verbatim: DisplayText.sanitize(slot.label))
                }
                .focused(focus, equals: slot.id)
                .onSubmit(submit)
                if slot.persistencePolicy == .allowed {
                    Toggle("Remember", isOn: $remember)
                }
                Button("Submit", action: submit)
                    .disabled(!canSubmit)
            }
            if let refusal = session.result.slots[slot.id] { refusalText(refusal) }
        }
        .onDisappear { SecretEntry.clear(&entry) }
    }

    private var canSubmit: Bool { !entry.isEmpty && !session.isSubmitting }

    /// Return in an empty field does nothing, like the button.
    private func submit() {
        guard canSubmit else { return }
        model.submitTyped(&entry, for: slot, remember: remember, displayed: displayed, from: promptKey, in: session)
    }
}

/// The window a prompt is in, known once its view has been placed there.
@MainActor
final class PromptWindow {
    weak var window: NSWindow?

    /// Makes the system's text editor give up the text it holds.
    func endEditing() {
        guard let window, (window.firstResponder as? NSTextView)?.isFieldEditor == true else { return }
        window.makeFirstResponder(nil)
    }
}

private struct PromptWindowReader: NSViewRepresentable {
    let window: PromptWindow

    final class Reader: NSView {
        var holder: PromptWindow?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            holder?.window = window
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    func makeNSView(context: Context) -> Reader {
        let view = Reader()
        view.holder = window
        return view
    }

    func updateNSView(_ view: Reader, context: Context) {}
}
