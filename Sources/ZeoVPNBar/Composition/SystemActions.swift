import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// What the app asks macOS to show outside its own windows. Views call only
/// this, so a graph without the real one can open nothing.
@MainActor
protocol SystemActions: Sendable {
    /// Where a certificate file comes from after "Import…".
    func certificateFile() -> CertificateFileSource
    /// Asks where to save a report. Nil if nowhere.
    func reportDestination(suggestedName: String) -> URL?
    /// The page of System Settings about notifications. Nil if it is not to open.
    func notificationSettingsPage() -> URL?
}

enum CertificateFileSource: Equatable, Sendable {
    /// The user chooses it, with `certificateFileDialog(isPresented:chosen:)`.
    case dialog
    case file(URL)
    case none
}

/// For injected graphs: opens nothing.
struct NoSystemActions: SystemActions {
    nonisolated init() {}
    func certificateFile() -> CertificateFileSource { .none }
    func reportDestination(suggestedName: String) -> URL? { nil }
    func notificationSettingsPage() -> URL? { nil }
}

struct LiveSystemActions: SystemActions {
    nonisolated init() {}
    func certificateFile() -> CertificateFileSource { .dialog }

    func reportDestination(suggestedName: String) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedName
        panel.allowedContentTypes = [.json]
        return panel.runModal() == .OK ? panel.url : nil
    }

    func notificationSettingsPage() -> URL? { SettingsDisplay.notificationSettings }
}

/// Opens the page that the graph names, or nothing.
struct NotificationSettingsButton: View {
    let actions: any SystemActions
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button("Open System Settings…") {
            if let page = actions.notificationSettingsPage() { openURL(page) }
        }
    }
}

extension View {
    func certificateFileDialog(isPresented: Binding<Bool>, chosen: @escaping (Result<URL, any Error>) -> Void) -> some View {
        fileImporter(isPresented: isPresented, allowedContentTypes: [.pkcs12], onCompletion: chosen)
    }

    func openVPNFileDialog(isPresented: Binding<Bool>, types: [UTType], chosen: @escaping (URL) -> Void) -> some View {
        fileImporter(isPresented: isPresented, allowedContentTypes: types) { result in
            if case .success(let url) = result { chosen(url) }
        }
    }
}
