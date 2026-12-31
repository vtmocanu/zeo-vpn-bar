import AppKit
import SwiftUI
import VPNCore

/// The menu bar popover over the live model.
struct PopoverView: View {
    let model: AppModel
    @State private var actions: PopoverActions
    /// Quit was chosen and may still need the user's answer.
    @State private var asksToQuit = false
    /// The profile that is signed in to here, if one is; its prompt replaces
    /// the list.
    @State private var session: PromptSession
    @State private var watcher: PopoverWindowWatcher
    private let probe: PopoverSignInProbe?
    /// Why the line about shared addresses could not be turned off.
    @State private var sameAddressesFailure: String?
    @State private var largeShareFailures: [ProfileID: String] = [:]
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    init(model: AppModel, probe: PopoverSignInProbe? = nil) {
        self.model = model
        self.probe = probe
        _actions = State(initialValue: PopoverActions(model: model))
        let watcher = PopoverWindowWatcher()
        let session = PromptSession(surface: .popover) { [weak watcher] in watcher?.emptyFields() }
        watcher.dismissed = { [weak session, weak watcher] trigger in
            guard let session else { return }
            session.clear(trigger)
            probe?.emptied(trigger, session, watcher?.window)
        }
        watcher.attached = { [weak session] isWatched in
            session?.closingIsWatched = isWatched
            if !isWatched { session?.show(nil) }
            if let session { probe?.attached(isWatched, session) }
        }
        _session = State(initialValue: session)
        _watcher = State(initialValue: watcher)
    }

    var body: some View {
        // One container, not a Group: in the menu bar the prompt did not appear
        // with a Group (seen on a real screen, not in a hosted view). A reader
        // that goes away counts as losing the window.
        VStack(spacing: 0) {
            if let prompt { signIn(prompt) } else if let question { answer(question) } else { list }
        }
        .background(PopoverWindowReader(watcher: watcher))
        .onChange(of: isCurrent) { model.followPopoverPrompt(session) }
        .onAppear { model.followPopoverPrompt(session) }
        // An old question must come back neither in a popover that is opened
        // again nor with the next connection.
        .onDisappear {
            asksToQuit = false
            sameAddressesFailure = nil
            largeShareFailures = [:]
            session.clear(.dismissed)
        }
        .onChange(of: model.quitQuestion == nil) { asksToQuit = false }
    }

    private struct Prompt {
        let key: PromptSession.Key
        let profile: VPNProfile
        let slots: [CredentialSlotDescriptor]
        let explanations: [CredentialSlotID: String]
        let serverChanged: Bool
        let remembered: Set<CredentialSlotID>
    }

    /// The prompt still is the one its attempt waits for.
    private var isCurrent: Bool {
        guard let id = session.identity?.profileID else { return false }
        return model.offersPopoverSignIn(in: session) && model.popoverPromptIdentity(id) == session.identity
    }

    private var prompt: Prompt? {
        guard isCurrent, let key = session.key, case .credentials(let id, let attempt) = key.identity,
              let profile = model.profiles.first(where: { $0.id == id }) else { return nil }
        let slots = model.promptedSlots(id, of: attempt)
        return Prompt(key: key, profile: profile, slots: slots, explanations: model.promptExplanations(id, of: attempt),
                      serverChanged: model.promptFollowsServerChange(id, of: attempt),
                      remembered: Set(slots.filter { model.remembersByDefault(attempt, $0) }.map(\.id)))
    }

    private func signIn(_ prompt: Prompt) -> some View {
        PopoverPromptView(
            name: DisplayText.sanitize(prompt.profile.displayName), slots: prompt.slots, explanations: prompt.explanations,
            serverChanged: prompt.serverChanged, remembered: prompt.remembered, session: session, promptKey: prompt.key,
            submit: { model.submitPopover(&$0, for: prompt.slots, remember: $1, from: prompt.key, in: session) },
            cancel: { model.cancelTyped(from: prompt.key, in: session) },
            back: { model.leavePopoverPrompt(from: prompt.key, in: session) },
            shown: { probe?.shown(prompt.key, $0) }
        )
        .id(prompt.key)
        .frame(width: PopoverContentView.width)
    }

    private struct Question {
        let key: PromptSession.Key
        let profile: VPNProfile
        let form: GatewayChallengeDisplay
    }

    private var question: Question? {
        guard isCurrent, let key = session.key, let form = model.question(key.identity),
              let profile = model.profiles.first(where: { $0.id == key.identity.profileID }) else { return nil }
        return Question(key: key, profile: profile, form: form)
    }

    private func answer(_ question: Question) -> some View {
        PopoverQuestionView(
            name: DisplayText.sanitize(question.profile.displayName), form: question.form, session: session,
            submit: { model.submitAnswers(&$0, selections: $1, for: question.form, from: question.key, in: session, error: &$2) },
            cancel: { model.cancelTyped(from: question.key, in: session) },
            back: { model.leavePopoverPrompt(from: question.key, in: session) },
            shown: { probe?.shown(question.key, $0) }
        )
        .id(question.key)
        .frame(width: PopoverContentView.width)
    }

    private var list: some View {
        PopoverContentView(
            display: model.popoverDisplay,
            notice: session.notice?.text,
            refusal: actions.refusal(for:),
            perform: { action, id in Task { await actions.perform(action, on: id) } },
            open: open,
            enter: { if !model.openPopoverPrompt($0, in: session) { open(.profile($0)) } },
            quit: { if model.quitQuestion == nil { model.quitFromMenu() } else { asksToQuit = true } },
            confirmQuit: model.quitFromMenu,
            quitQuestion: asksToQuit ? model.quitQuestion : nil,
            keepsEditing: model.hasUnsavedChanges,
            keepRunning: { asksToQuit = false },
            hideSameAddresses: { pair in Task { sameAddressesFailure = await model.hideSameAddresses(pair)?.text } },
            sameAddressesFailure: sameAddressesFailure,
            hideLargeShare: { share in Task { largeShareFailures[share.id] = await model.hideLargeShare(share)?.text } },
            largeShareFailures: largeShareFailures
        )
    }

    private func open(_ request: WindowRequest?) {
        if let request { model.requestWindow(request) }
        // Asked first: a window opened by an app that is not active may stay
        // behind the windows of the one that is.
        NSApp.activate()
        dismiss()
        openWindow(id: MainWindow.id)
        MainWindow.bringForward()
    }
}

/// As high as its content wants to be, up to a maximum, whatever height is
/// offered. Without it the list had no height in the menu bar window: the scroll
/// view was taken, and that can shrink to nothing.
struct CappedHeight: Layout {
    let maximum: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard let content = subviews.first else { return .zero }
        // Text measured at no width would be endlessly high.
        let width = proposal.width.flatMap { $0 > 0 && $0.isFinite ? $0 : nil }
        let ideal = content.sizeThatFits(ProposedViewSize(width: width, height: nil))
        return CGSize(width: width ?? ideal.width, height: min(ideal.height, maximum))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        subviews.first?.place(at: bounds.origin, proposal: ProposedViewSize(bounds.size))
    }
}

/// Lays the scroll bar over the rows, also where macOS always shows it beside
/// them: otherwise a coloured row and the lines end before the menu's edge.
struct OverlayScroller: NSViewRepresentable {
    final class Marker: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            apply()
        }

        override func layout() {
            super.layout()
            apply()
        }

        private func apply() {
            guard let scroll = enclosingScrollView, scroll.scrollerStyle != .overlay else { return }
            scroll.scrollerStyle = .overlay
        }
    }

    func makeNSView(context: Context) -> Marker { Marker() }
    func updateNSView(_ view: Marker, context: Context) { view.needsLayout = true }
}

/// The popover's content. It reads values only, so it can be shown without a
/// running model.
struct PopoverContentView: View {
    static let width: CGFloat = 320

    let display: PopoverDisplay
    /// Above the list: why a press on a prompt that has gone sent nothing.
    var notice: String?
    let refusal: (ProfileID) -> String?
    let perform: (PopoverActions.Action, ProfileID) -> Void
    /// Opens the main window, on what is asked for when given.
    let open: (WindowRequest?) -> Void
    /// Enter or Answer in a row; opens the main window unless it is given.
    var enter: ((ProfileID) -> Void)?
    let quit: () -> Void
    var confirmQuit: () -> Void = {}
    /// Replaces the footer while Quit waits for an answer.
    var quitQuestion: String?
    var keepsEditing = false
    var keepRunning: () -> Void = {}
    var hideSameAddresses: (SameAddressesDisplay.Pair) -> Void = { _ in }
    var sameAddressesFailure: String?
    var hideLargeShare: (LargeShareDisplay) -> Void = { _ in }
    var largeShareFailures: [ProfileID: String] = [:]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            if let notice {
                Text(verbatim: notice)
                    .font(.caption)
                    .foregroundStyle(StatusColor.bad)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                Divider()
            }
            content
            if let shared = display.sameAddresses {
                Divider()
                sameAddresses(shared)
            }
            ForEach(display.largeShares) { share in
                Divider()
                largeShare(share)
            }
            if let hidden = display.hidden {
                Divider()
                Button { open(nil) } label: { Text(verbatim: hidden) }
                    .buttonStyle(PopoverSmallButtonStyle())
                    .accessibilityHint("Opens the main window, which lists every VPN")
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
            }
            if let failed = display.failedChecks {
                Divider()
                Button { open(.checks) } label: {
                    Label { Text(verbatim: failed) } icon: { Image(systemName: "xmark.circle.fill").foregroundStyle(StatusColor.bad) }
                }
                .buttonStyle(PopoverSmallButtonStyle())
                .accessibilityLabel(Text(verbatim: failed))
                .accessibilityHint("Opens the Checks page")
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
            }
            if let newer = display.newerProfiles {
                Divider()
                Button { open(nil) } label: { Text(verbatim: newer) }
                    .buttonStyle(PopoverSmallButtonStyle())
                    .accessibilityHint("Opens the main window, which lists them")
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
            }
            if let pending = display.pendingDeletions {
                Divider()
                Text(verbatim: pending)
                    .font(.caption)
                    .foregroundStyle(StatusColor.quiet)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
            }
            Divider()
            HStack {
                Text(verbatim: display.helper)
                Spacer()
                Text(verbatim: "Version " + display.version)
            }
            .font(.caption)
            .foregroundStyle(StatusColor.quiet)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            Divider()
            if let quitQuestion {
                QuitQuestionView(question: quitQuestion, returnQuits: true, keepsEditing: keepsEditing, confirm: confirmQuit, cancel: keepRunning)
            } else {
                footer
            }
        }
        .frame(width: Self.width)
    }

    private func sameAddresses(_ shared: SameAddressesDisplay) -> some View {
        addressLine(shared.text, failure: sameAddressesFailure) {
            Button("Details") { open(.profile(shared.details)) }
                .accessibilityLabel("Details about the shared addresses")
            if let pair = shared.pair {
                Button("Don't show again") { hideSameAddresses(pair) }
                    .buttonStyle(PopoverSmallButtonStyle(opensWindow: false))
                    .accessibilityHint("Comes back when the shared addresses change")
            }
        }
    }

    private func largeShare(_ share: LargeShareDisplay) -> some View {
        addressLine(share.text, failure: largeShareFailures[share.id]) {
            Button("Details") { open(.profile(share.id)) }
                .accessibilityLabel("Details about the addresses of this VPN")
            Button("Don't show again for this VPN") { hideLargeShare(share) }
                .buttonStyle(PopoverSmallButtonStyle(opensWindow: false))
                .accessibilityHint("Comes back when the number is clearly higher")
        }
    }

    private func addressLine(_ text: String, failure: String?, @ViewBuilder buttons: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: text)
            if let failure {
                Text(verbatim: "The line could not be turned off. " + failure)
                    .foregroundStyle(StatusColor.bad)
            }
            HStack(spacing: 16) { buttons() }
            .buttonStyle(PopoverSmallButtonStyle())
        }
        .font(.caption)
        .fixedSize(horizontal: false, vertical: true)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("Zeo VPN")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                if let counts = display.header {
                    Text(verbatim: counts)
                        .font(.caption)
                        .foregroundStyle(StatusColor.quiet)
                }
            }
            Spacer()
            Button { open(.newProfile) } label: { Image(systemName: "plus") }
                .accessibilityLabel("New profile")
                .help("New profile")
                .disabled(!display.canAddProfile)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    @ViewBuilder
    private var content: some View {
        switch display.content {
        case .loading:
            Text("Loading profiles…")
                .foregroundStyle(StatusColor.quiet)
                .frame(maxWidth: .infinity)
                .padding(20)
        case .storageNeedsAttention:
            VStack(spacing: 10) {
                Text("Profile storage needs attention")
                Button("Open") { open(nil) }
            }
            .frame(maxWidth: .infinity)
            .padding(20)
        case .empty:
            VStack(spacing: 10) {
                Text("No VPNs yet").font(.headline)
                Button("Add a VPN") { open(.newProfile) }
                    .buttonStyle(.borderedProminent)
                    .disabled(!display.canAddProfile)
            }
            .frame(maxWidth: .infinity)
            .padding(20)
        case .allHidden:
            VStack(spacing: 10) {
                Text("All VPNs are hidden").font(.headline)
                Button("Open Zeo VPN Bar") { open(nil) }
            }
            .frame(maxWidth: .infinity)
            .padding(20)
        case .rows(let rows):
            // Scrolls only when the rows do not fit, so the header and the
            // footer always stay on screen.
            CappedHeight(maximum: 440) {
                ViewThatFits(in: .vertical) {
                    list(rows)
                    ScrollView { list(rows).background(OverlayScroller()) }
                }
            }
        }
    }

    private func list(_ rows: [PopoverRowDisplay]) -> some View {
        VStack(spacing: 0) {
            ForEach(rows) { row in
                if row.id != rows.first?.id { Divider() }
                PopoverRowView(row: row, refusal: refusal(row.id), perform: { perform($0, row.id) }, open: { open(.profile(row.id)) },
                               enter: { if let enter { enter(row.id) } else { open(.profile(row.id)) } })
            }
        }
    }

    private var footer: some View {
        VStack(spacing: 0) {
            Button { open(nil) } label: { footerLabel("Open Zeo VPN Bar…", "⌘O") }
                .keyboardShortcut("o")
            Button(action: quit) { footerLabel("Quit", "⌘Q") }
                .keyboardShortcut("q")
        }
        .buttonStyle(.borderless)
        .foregroundStyle(.primary)
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
    }

    private func footerLabel(_ title: String, _ shortcut: String) -> some View {
        HStack {
            Text(verbatim: title)
            Spacer()
            Text(verbatim: shortcut)
                .foregroundStyle(StatusColor.quiet)
                .accessibilityHidden(true)
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
    }
}

struct PopoverRowView: View {
    let row: PopoverRowDisplay
    let refusal: String?
    let perform: (PopoverActions.Action) -> Void
    /// Opens the main window on this profile.
    let open: () -> Void
    let enter: () -> Void

    var body: some View {
        VStack(alignment: .trailing, spacing: 8) {
            HStack(spacing: 12) {
                StatusMarkView(mark: row.mark)
                VStack(alignment: .leading, spacing: 3) {
                    text
                    if row.namesWait {
                        Button(action: open) {
                            Text(verbatim: PopoverRowDisplay.namesWaitText)
                                .font(.caption)
                                .foregroundStyle(StatusColor.warning)
                                .underline()
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text(verbatim: PopoverRowDisplay.namesWaitText + ", " + row.name))
                        .accessibilityHint("Opens the page of this VPN")
                    }
                    if row.secondary == .details {
                        Button("Details") { run(.details) }
                            .buttonStyle(PopoverSmallButtonStyle())
                            .accessibilityLabel(Text(verbatim: "Details for " + row.name))
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if !hasTwoControls { primary }
            }
            // Beside the text, two controls would leave it too little width.
            if hasTwoControls {
                HStack(spacing: 12) {
                    secondary
                    primary
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .background(row.mark == .needsUser ? StatusColor.warning.opacity(0.1) : .clear)
    }

    /// Details is a small button under the text, not a control of its own.
    private var hasTwoControls: Bool { row.secondary != nil && row.secondary != .details }

    private var text: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(verbatim: row.name)
                .fontWeight(.semibold)
                .lineLimit(2)
            Text(verbatim: row.line)
                .font(.callout)
                .foregroundStyle(row.mark.color)
            ForEach(row.notes, id: \.self) { note in
                Text(verbatim: note)
                    .font(.caption)
                    .foregroundStyle(StatusColor.quiet)
            }
            if let facts = row.facts {
                Text(verbatim: facts)
                    .font(.caption.monospaced())
                    .foregroundStyle(StatusColor.quiet)
            }
            ForEach(row.warnings, id: \.self) { warning in
                Text(verbatim: warning)
                    .font(.caption)
                    .foregroundStyle(StatusColor.warning)
            }
            if let refusal {
                Text(verbatim: refusal)
                    .font(.caption)
                    .foregroundStyle(StatusColor.bad)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var secondary: some View {
        switch row.secondary {
        case .enter?: button(.enter, prominent: true)
        case .answer?: button(.answer, prominent: true)
        case .tryAgain?: button(.tryAgain)
        case .retryCleanup?: button(.retryCleanup)
        // Shown as a link under the state line.
        case .details?, nil: EmptyView()
        }
    }

    @ViewBuilder
    private func button(_ kind: PopoverRowDisplay.Secondary, prominent: Bool = false) -> some View {
        let label = Button(kind.title) { run(kind) }
            .accessibilityLabel(Text(verbatim: kind.title + ", " + row.name))
        if prominent {
            label.buttonStyle(.borderedProminent)
        } else {
            label
        }
    }

    private func run(_ kind: PopoverRowDisplay.Secondary) {
        if let action = kind.action { perform(action) } else if kind == .enter || kind == .answer { enter() } else { open() }
    }

    @ViewBuilder
    private var primary: some View {
        switch row.primary {
        case .connect: connection(isOn: false) { perform(.connect) }
        case .disconnect: connection(isOn: true) { perform(.disconnect) }
        case .cancel:
            Button("Cancel") { perform(.disconnect) }
                .accessibilityLabel(Text(verbatim: "Cancel, " + row.name))
        case .disabled: connection(isOn: false) {}.disabled(true)
        }
    }

    /// The switch follows the runtime state; flipping it only asks for a change.
    private func connection(isOn: Bool, flip: @escaping () -> Void) -> some View {
        Toggle(isOn: Binding(get: { isOn }, set: { _ in flip() })) {
            Text(verbatim: row.name + " connection")
        }
        .toggleStyle(.switch)
        .labelsHidden()
        .tint(StatusColor.good)
    }
}
