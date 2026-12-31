import ProfileStore
import SwiftUI
import VPNCore

/// The VPN's own checks. Unlike the rest of the editor, each one is saved by its
/// own form: a check runs as it was saved, whatever else is typed here.
struct EditorChecksTab: View {
    let editor: ProfileEditor
    @State private var form: CheckFormRequest?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            EditorNote("Confirm that this VPN really works for you. These checks use only its tunnel. They run after it connects, then on their own schedule, and are skipped while it is down.")
            if let checks = editor.model.checks, let id = editor.profileID {
                content(checks, .profile(id))
            } else {
                EditorNote("Save this VPN first. Then you can add checks to it.")
            }
            EditorNote("Checks only read. A failing check never disconnects the VPN or changes DNS or routes.")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .sheet(item: $form) { request in
            if let checks = editor.model.checks {
                CheckFormView(model: checks, request: request)
                    .modifier(QuitQuestionSheet(model: editor.model))
            }
        }
    }

    @ViewBuilder
    private func content(_ checks: ChecksModel, _ scope: CheckDefinition.Scope) -> some View {
        if let problem = checks.problem {
            Text(verbatim: problem.text)
                .foregroundStyle(StatusColor.bad)
        }
        if case .ready? = checks.state {
            let hasList = !checks.checks(of: scope).isEmpty || checks.newerCount(of: scope) > 0
            if hasList { CheckListView(model: checks, scope: scope) { form = CheckFormRequest(check: $0, vpn: name) } }
            Button { form = CheckFormRequest(scope: scope, vpn: name) } label: { Label("New Check…", systemImage: "plus") }
                .disabled(!checks.canAdd(to: scope))
            if !hasList, let limit = checks.limit(reachedBy: scope) { EditorNote(limit) }
            EditorNote("A check is saved at once, also if you cancel this window.")
        } else {
            EditorNote("The saved checks cannot be used now. See the Checks page.")
        }
    }

    /// As it is saved, not as it is typed.
    private var name: String? {
        editor.model.profiles.first { $0.id == editor.profileID }.map { DisplayText.sanitize($0.displayName) }
    }
}
