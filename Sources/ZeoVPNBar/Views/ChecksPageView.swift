import LocalChecks
import ProfileStore
import SwiftUI
import VPNCore

/// The user's checks of this Mac: what each one tests, and what it last saw.
/// The window's detail column scrolls it.
struct ChecksPageView: View {
    let model: ChecksModel
    /// Opens the form for a check, or for a new one.
    let openForm: (CheckDefinition?) -> Void
    @State private var deleting: CheckDefinition?
    @State private var confirmingStartOver = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header
            if let problem = model.problem {
                Text(verbatim: problem.text)
                    .foregroundStyle(StatusColor.bad)
            }
            switch model.state {
            case nil: ProgressView()
            case .ready(let checks)?: list(checks)
            case .unreadable?: unreadable
            case .newerVersion?:
                note("Your checks were saved by a newer version of Zeo VPN Bar. Update the app to use them. The file has not been changed, and no check runs.")
            case .blocked?:
                note("The checks file could not be read, and the app cannot tell what is in it. It has not been changed, and no check runs. Look for checks.json in the app's Application Support folder.")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .confirmationDialog("Delete this check?", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting) { check in
            Button("Delete Check", role: .destructive) { Task { await model.delete(check) } }
            Button("Cancel", role: .cancel) {}
        } message: { check in
            Text(verbatim: CheckDisplay(check).title)
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text("Checks")
                    .font(.title.bold())
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                Button("Run All Now") { Task { await model.runAll() } }
                    .disabled(model.checks.isEmpty)
                Button("New Check…") { openForm(nil) }
                    .disabled(!model.canAdd)
            }
            Text("Tests you define, with the result you expect. Each row says exactly what was tested; a pass claims nothing more than that. Checks only read and never change this Mac.")
                .foregroundStyle(StatusColor.quiet)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private func list(_ checks: [CheckDefinition]) -> some View {
        if checks.isEmpty {
            note(CheckDisplay.noChecks(newCheckSchedule: model.newCheckSchedule))
        } else {
            // Every minute, for "last run".
            TimelineView(.periodic(from: .now, by: 60)) { context in
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(checks, id: \.id) { check in
                        if check.id != checks.first?.id { Divider() }
                        CheckRowView(row: CheckRowDisplay(
                            check, last: model.lastRuns[check.id], isRunning: model.running[check.id] != nil, now: max(context.date, .now)
                        )) {
                            Button("Try It Now") { Task { await model.run(check) } }
                                .disabled(model.running[check.id] != nil)
                            Button("Edit…") { openForm(check) }
                            Button("Delete…", role: .destructive) { deleting = check }
                        }
                        .background(CheckRowProbe(model: model, run: model.running[check.id] == nil ? model.lastRuns[check.id] : nil))
                    }
                }
                .pageCard()
            }
            if checks.count >= CheckStore.maximumChecks {
                note("The list is full: at most \(CheckStore.maximumChecks) checks.")
            }
        }
        note("macOS may ask whether Zeo VPN Bar may find devices on your local network. Without that permission, checks of local addresses may fail.")
    }

    private var unreadable: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("The checks file is damaged. It has not been changed, and no check runs.")
            Button("Start Over…") { confirmingStartOver = true }
        }
        .pageCard()
        .confirmationDialog("Start over with no checks?", isPresented: $confirmingStartOver) {
            Button("Start Over", role: .destructive) { Task { await model.startOver() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("A copy of the damaged file is kept beside it.")
        }
    }

    private func note(_ text: String) -> some View {
        Text(verbatim: text)
            .foregroundStyle(StatusColor.quiet)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// The form that is open: for this check, or for a new one.
struct CheckFormRequest: Identifiable {
    let id = UUID()
    let check: CheckDefinition?
}

/// The way to the checks on a page without a sidebar: they can run there too.
struct ChecksBar: View {
    let model: ChecksModel?
    @Binding var isOpen: Bool

    var body: some View {
        if let model {
            let display = ChecksSidebarDisplay(model)
            Divider()
            HStack(spacing: 10) {
                Button("Checks…") { isOpen = true }
                if display.showsMark {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(StatusColor.bad)
                        .accessibilityHidden(true)
                }
                Text(verbatim: display.text)
                    .foregroundStyle(StatusColor.quiet)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 10)
            .background(.bar)
        }
    }
}

/// The whole page as a sheet, for ``ChecksBar``.
struct ChecksSheet: ViewModifier {
    let app: AppModel
    @Binding var isOpen: Bool

    func body(content: Content) -> some View {
        content.sheet(isPresented: $isOpen) {
            if let model = app.checks {
                ChecksSheetContent(app: app, model: model)
                    .modifier(QuitQuestionSheet(model: app))
            }
        }
    }
}

struct ChecksSheetContent: View {
    let app: AppModel
    let model: ChecksModel
    @State private var form: CheckFormRequest?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                ChecksPageView(model: model) { form = CheckFormRequest(check: $0) }
                    .padding(24)
            }
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
        }
        .frame(minWidth: 560, idealWidth: 620, minHeight: 400, idealHeight: 520)
        .sheet(item: $form) {
            CheckFormView(model: model, check: $0.check)
                .modifier(QuitQuestionSheet(model: app))
        }
    }
}

/// The sidebar's entry for the page, in the form of ``HelperSidebarRow``.
struct ChecksSidebarRow: View {
    let display: ChecksSidebarDisplay
    @Environment(\.backgroundProminence) private var prominence

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Checks")
                    .fontWeight(.medium)
                Text(verbatim: display.text)
                    .font(.caption)
                    .foregroundStyle(StatusColor.quiet)
            }
            .lineLimit(2)
            Spacer(minLength: 0)
            if display.showsMark {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(prominence == .increased ? Color.primary : StatusColor.bad)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Checks")
        .accessibilityValue(Text(verbatim: display.text))
    }
}

/// One check: its test on the left, its last result and buttons below.
struct CheckRowView<Buttons: View>: View {
    let row: CheckRowDisplay
    @ViewBuilder let buttons: Buttons

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol)
                .foregroundStyle(color)
                .frame(width: 18)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: row.title)
                        .fontWeight(.medium)
                    Text(verbatim: row.expectation)
                        .foregroundStyle(StatusColor.quiet)
                    Text(verbatim: row.result)
                    if let detail = row.detail {
                        Text(verbatim: detail)
                            .font(.caption)
                            .foregroundStyle(StatusColor.quiet)
                    }
                    Text(verbatim: row.timing)
                        .font(.caption)
                        .foregroundStyle(StatusColor.quiet)
                }
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
                .accessibilityElement(children: .combine)
                HStack { buttons }
                    .controlSize(.small)
                    .padding(.top, 4)
            }
        }
        .padding(.vertical, 10)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text(verbatim: row.title))
    }

    private var symbol: String {
        switch row.mark {
        case .pass?: return "checkmark.circle.fill"
        case .failed?: return "xmark.circle.fill"
        case .observed?: return "info.circle"
        case nil: return "circle.dashed"
        }
    }

    private var color: Color {
        switch row.mark {
        case .pass?: return StatusColor.good
        case .failed?: return StatusColor.bad
        case .observed?, nil: return StatusColor.quiet
        }
    }
}
