import LocalChecks
import SwiftUI
import VPNCore

/// Creates or edits one check. Try it now runs what is typed and saves
/// nothing.
struct CheckFormView: View {
    let model: ChecksModel
    let check: CheckDefinition?
    /// The name of the VPN whose check it is.
    let vpn: String?
    @State private var form: CheckForm
    @State private var problem: CheckForm.Problem?
    /// The run of what is typed; any change of the form ends it.
    @State private var trial = Trial.none
    /// Nil when no test run of this form is open.
    @State private var trialNumber: UInt64?
    @State private var saving = false
    @State private var failure: ChecksModel.Problem?
    @Environment(\.dismiss) private var dismiss
    @Environment(QuitSheet.self) private var quitSheet: QuitSheet?
    /// Kept with `form`: a new value of this view must not move what it is compared with.
    @State private var opened: CheckForm
    @FocusState private var focusedField: CheckForm.Field?

    private enum Trial: Equatable {
        case none
        case running
        case ended(CheckResultDisplay)
        case skipped(CheckSkip)
    }

    init(model: ChecksModel, check: CheckDefinition?, scope: CheckDefinition.Scope = .thisMac, vpn: String? = nil) {
        self.model = model
        self.check = check
        self.vpn = vpn
        let opened = check.map { CheckForm($0) } ?? CheckForm(scope: scope, schedule: model.newCheckSchedule)
        _opened = State(initialValue: opened)
        _form = State(initialValue: opened)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(verbatim: (check == nil ? "New check" : "Edit check") + (vpn.map { " for " + $0 } ?? ""))
                .font(.title2.bold())
                // A long VPN name wraps.
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
                .padding(.horizontal, 28)
                .padding(.vertical, 18)
            Divider()
            ScrollView {
                fields
                    .padding(.horizontal, 28)
                    .padding(.vertical, 20)
            }
            Divider()
            // In sight before saving, wherever the fields are scrolled to.
            if let typed = try? form.definition() {
                EditorNote(CheckDisplay(typed).egress)
                    .padding(.horizontal, 28)
                    .padding(.top, 12)
            }
            footer
        }
        .frame(minWidth: 520, idealWidth: 560, minHeight: 420, idealHeight: 520)
        // Without it, the choice of what to test has the keyboard at first.
        .defaultFocus($focusedField, Self.firstField(of: opened.subject))
        .onChange(of: form) {
            problem = nil
            failure = nil
            endTrial()
        }
        .onChange(of: saving || form != opened, initial: true) { _, unsaved in quitSheet?.hasUnsavedChanges = unsaved }
        // What a test run saw holds only while the VPN's tunnel lasts.
        .onChange(of: model.period(of: form.scope)) { endTrial() }
        .onDisappear { endTrial() }
    }

    static func firstField(of subject: CheckForm.Subject) -> CheckForm.Field {
        switch subject {
        case .connection: .host
        case .resolver: .resolver
        case .systemLookup: .name
        case .website: .website
        }
    }

    private var fields: some View {
        VStack(alignment: .leading, spacing: 18) {
            EditorGroup(title: "What to test") {
                Picker("What to test", selection: $form.subject) {
                    ForEach(form.subjects, id: \.self) { Text(verbatim: $0.title).tag($0) }
                }
                // Four segments are wider than the form.
                .pickerStyle(.menu)
                .labelsHidden()
                .fixedSize()
            }
            switch form.subject {
            case .connection:
                HStack(alignment: .top, spacing: 16) {
                    field("Host", text: $form.host, .host)
                    field("Port", text: $form.port, .port)
                        .frame(width: 110)
                }
                if form.needsResolver { field("Resolver to ask for the host's address", text: $form.resolver, .resolver) }
            case .resolver:
                field("Resolver address", text: $form.resolver, .resolver)
                field("Name", text: $form.name, .name)
            case .systemLookup:
                field("Name", text: $form.name, .name)
            case .website:
                field("Address of the page", text: $form.website, .website)
                EditorNote(CheckForm.websiteBelongsToThisMac)
                EditorNote("Checks are saved as plain text. Do not enter a page whose address is itself a secret.")
            }
            EditorGroup(title: "Expected result", note: "Optional") {
                if form.subject == .connection {
                    Picker("Expected result", selection: $form.connectExpectation) {
                        ForEach(CheckDefinition.ConnectExpectation.allCases, id: \.self) { Text(verbatim: CheckForm.title($0)).tag(Optional($0)) }
                        Text(verbatim: CheckForm.title(nil as CheckDefinition.ConnectExpectation?)).tag(nil as CheckDefinition.ConnectExpectation?)
                    }
                    .labelsHidden()
                    .fixedSize()
                } else if form.subject == .website {
                    Picker("Expected result", selection: $form.websiteExpectation) {
                        ForEach(CheckDefinition.WebsiteExpectation.allCases, id: \.self) { Text(verbatim: CheckForm.title($0)).tag(Optional($0)) }
                        Text(verbatim: CheckForm.title(nil as CheckDefinition.WebsiteExpectation?)).tag(nil as CheckDefinition.WebsiteExpectation?)
                    }
                    .labelsHidden()
                    .fixedSize()
                    if form.websiteExpectation == .successOrRedirect { EditorNote("A redirect counts as an answer. It is not followed.") }
                } else {
                    Picker("Expected result", selection: $form.lookupChoice) {
                        ForEach(CheckForm.LookupChoice.allCases, id: \.self) { Text(verbatim: $0.title).tag($0) }
                    }
                    .labelsHidden()
                    .fixedSize()
                    if form.lookupChoice == .within { field("Network", text: $form.prefix, .prefix) }
                }
            }
            HStack(alignment: .top, spacing: 24) {
                EditorGroup(title: "Give up after") {
                    Picker("Give up after", selection: $form.timeout) {
                        ForEach(CheckDefinition.Timeout.allCases, id: \.self) { Text(verbatim: CheckForm.title($0)).tag($0) }
                    }
                    .labelsHidden()
                    .fixedSize()
                }
                EditorGroup(title: "Run") {
                    Picker("Run", selection: $form.schedule) {
                        CheckScheduleChoices()
                    }
                    .labelsHidden()
                    .fixedSize()
                }
            }
            if form.canNotify {
                VStack(alignment: .leading, spacing: 3) {
                    Toggle("Notify me when this starts failing", isOn: $form.notifiesWhenFailing)
                        .toggleStyle(.checkbox)
                    EditorNote("After two scheduled runs in a row failed.")
                }
            }
            trialResult
        }
    }

    private func field(_ title: String, text: Binding<String>, _ field: CheckForm.Field) -> some View {
        let shown = problem.flatMap { $0.field == field ? $0.text : nil }
        return EditorGroup(title: title) {
            TextField(title, text: text)
                .labelsHidden()
                .textFieldStyle(.roundedBorder)
                .focused($focusedField, equals: field)
                .accessibilityLabel(Text(verbatim: title))
                .accessibilityHint(Text(verbatim: shown ?? ""))
            if let shown {
                Text(verbatim: shown)
                    .font(.caption)
                    .foregroundStyle(StatusColor.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private var trialResult: some View {
        switch trial {
        case .none:
            EmptyView()
        case .running:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Test run…")
            }
        case .skipped(let reason):
            Text(verbatim: "Test run: " + reason.text { model.vpnName($0) })
        case .ended(let result):
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: "Test run: " + CheckRowDisplay.verdict(result))
                    .foregroundStyle(result.mark == .failed ? StatusColor.bad : .primary)
                if let detail = result.detail { EditorNote(detail) }
            }
        }
    }

    private var footer: some View {
        HStack {
            Button("Try It Now") { tryOut() }
                .disabled(trial == .running)
            if let failure {
                Text(verbatim: failure.text)
                    .foregroundStyle(StatusColor.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Button("Cancel", role: .cancel) { dismiss() }
                .keyboardShortcut(.cancelAction)
            Button(check == nil ? "Add Check" : "Save") { save() }
                .keyboardShortcut(.defaultAction)
                .disabled(saving)
        }
        .padding(.horizontal, 28)
        .padding(.vertical, 14)
    }

    /// The typed check, or its problem beside the field.
    private func typed() -> CheckDefinition? {
        do throws(CheckForm.Problem) {
            return try form.definition(id: check?.id ?? CheckID())
        } catch {
            problem = error
            return nil
        }
    }

    private func tryOut() {
        guard let draft = typed() else { return }
        let number = model.newTrial()
        trialNumber = number
        trial = .running
        Task {
            let outcome = await model.tryOut(draft, trial: number)
            // Not the result of an older form.
            guard number == trialNumber else { return }
            switch outcome {
            case .finished(let result): trial = .ended(CheckResultDisplay(draft, observation: result.observation, elapsed: result.elapsed))
            case .skipped(let reason, _): trial = .skipped(reason)
            case .busy, .cancelled: trial = .none
            }
        }
    }

    private func endTrial() {
        guard let number = trialNumber else { return }
        trialNumber = nil
        trial = .none
        Task { await model.endTrial(number) }
    }

    private func save() {
        guard let new = typed() else { return }
        saving = true
        Task {
            failure = await model.save(new, replacing: check)
            saving = false
            if failure == nil { dismiss() }
        }
    }
}

/// The choices of a picker for a schedule.
struct CheckScheduleChoices: View {
    var body: some View {
        Text(verbatim: CheckForm.title(nil as CheckDefinition.Schedule?)).tag(nil as CheckDefinition.Schedule?)
        ForEach(CheckDefinition.Schedule.allCases, id: \.self) { Text(verbatim: CheckForm.title($0)).tag(Optional($0)) }
    }
}
