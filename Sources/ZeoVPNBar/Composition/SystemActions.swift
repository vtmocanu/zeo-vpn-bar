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
    func openNotificationSettings()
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
    func openNotificationSettings() {}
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

    func openNotificationSettings() { NSWorkspace.shared.open(SettingsDisplay.notificationSettings) }
}

extension View {
    func certificateFileDialog(isPresented: Binding<Bool>, chosen: @escaping (Result<URL, any Error>) -> Void) -> some View {
        fileImporter(isPresented: isPresented, allowedContentTypes: [.pkcs12], onCompletion: chosen)
    }
}
