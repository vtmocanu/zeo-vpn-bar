import CredentialStore
import Foundation
import LocalChecks
import ProfileStore
import VPNCore
import VPNRuntime

/// The demo's way to Quit, and all that it knows of the user's own VPNs.
struct DemoQuit: Sendable {
    /// The question that the user's own connections call for, if any.
    let question: @MainActor @Sendable () -> String?
    let quit: @MainActor @Sendable () -> Void
}

/// A running demo: a model of its own, over its own folder.
@MainActor
final class Demo {
    let model: AppModel
    private let folder: DemoFolder

    fileprivate init(model: AppModel, folder: DemoFolder) {
        self.model = model
        self.folder = folder
    }

    /// Waits until nothing of the model runs, then removes its folder.
    func end() async {
        await model.stop()
        folder.remove()
    }
}

/// Builds the demo from parts that reach nothing real: no Keychain, helper,
/// login item, dialog, notification or network, and no file outside its folder.
enum DemoComposition {
    @MainActor
    static func start(in place: URL = FileManager.default.temporaryDirectory, quit: DemoQuit) async throws -> Demo {
        let folder = try await DemoFolder.make(in: place)
        do {
            let examples = try DemoExamples()
            let paths = ProfileStorePaths(baseDirectory: folder.url)
            try await fill(paths, with: examples)
            let model = AppModel(dependencies: try dependencies(paths, folder, examples, quit))
            await model.start()
            for id in examples.connecting { await model.connect(id) }
            for check in examples.checksToRun { await model.checks?.run(check) }
            return Demo(model: model, folder: folder)
        } catch {
            folder.remove()
            throw error
        }
    }

    private static func fill(_ paths: ProfileStorePaths, with examples: DemoExamples) async throws {
        let store = ProfileStore(paths: paths, exampleCertificate: nil)
        try await store.load()
        for profile in examples.profiles { try await store.upsert(profile) }
        try await store.setHiddenInPopup(true, for: examples.hidden)
        try await CheckStore(paths: paths).save(examples.checks)
    }

    static func dependencies(_ paths: ProfileStorePaths, _ folder: DemoFolder, _ examples: DemoExamples, _ quit: DemoQuit) throws -> AppDependencies {
        let certificate = folder.url.appendingPathComponent("Example certificate.p12")
        // Nothing reads it; it only has to exist.
        try Data([0]).write(to: certificate)
        let details = ClientIdentityDetails(name: "Alex Example", expires: Date(timeIntervalSinceNow: 400 * 86_400))
        let helper = DemoHelper()
        return AppDependencies(
            profileStore: ProfileStore(paths: paths, exampleCertificate: details),
            credentialStore: CredentialStore(backend: DemoCredentialBackend(saved: examples.saved)),
            helperLeaseService: helper,
            helperStatusSource: helper,
            adapters: EngineAdapterRegistry(adapters: [examples.engine]),
            clock: ContinuousClock(),
            timeouts: .default,
            helperRemoval: helper,
            terminate: quit.quit,
            lookAtServerKey: { await DemoServerKey.look(at: $0) },
            quitQuestion: quit.question,
            checks: { ChecksModel(store: CheckStore(paths: paths), runner: CheckRunner(examples: examples.checkAnswers)) },
            loginItem: DemoLoginItem(),
            systemActions: DemoSystemActions(certificate: certificate)
        )
    }
}
