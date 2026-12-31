#if DEBUG
import AppKit
import CredentialStore
import CredentialStoreTestSupport
import Foundation
import OpenConnectEngine
import os
import ProfileStore
import SwiftUI
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// The invented server of the check on key approval. Every look and every
/// sign-in of the stand-in asks this value, and nothing opens a connection.
struct KeyApprovalServer: Sendable {
    enum Certificate: Int, Sendable {
        case notTrusted = 1
        case trusted
        /// Trusted only because of an issuer that was added to the Mac.
        case trustedByAddedIssuer
    }

    static let host = "vpn.example.com"
    static let profileName = "Changed Key VPN"
    static let newName = "New Key VPN"
    static let savedPin = "pin-sha256:" + String(repeating: "A", count: 43) + "="
    static let shownPin = "pin-sha256:" + String(repeating: "B", count: 42) + "A="

    private let certificate = OSAllocatedUnfairLock(initialState: Certificate.notTrusted)

    func show(_ value: Certificate) { certificate.withLock { $0 = value } }

    func look(at endpoint: VPNEndpoint) -> Result<ServerKeyReport, ServerKeyLookFailure> {
        guard let pin = ServerPin(rawValue: Self.shownPin) else { return .failure(.unusableCertificate) }
        let shown = certificate.withLock { $0 }
        return .success(ServerKeyReport(
            endpoint: endpoint, pin: pin, subject: Self.host, issuer: "Example Issuing CA",
            notBefore: Date(timeIntervalSinceNow: -30 * 86_400), notAfter: Date(timeIntervalSinceNow: 335 * 86_400),
            opinion: shown == .notTrusted ? .notTrusted : .trusted, needsAddedTrust: shown == .trustedByAddedIssuer
        ))
    }
}

/// Refuses a profile whose pin is not the server's. It says when it was given
/// the password, which must not happen with the saved one after an approval.
private struct KeyApprovalEngine: EngineAdapter {
    static let slot: CredentialSlotDescriptor? = CredentialSlotID(rawValue: "check.password").flatMap {
        try? CredentialSlotDescriptor(id: $0, kind: .password, persistencePolicy: .allowed, label: "Password")
    }
    let backend = VPNBackend.openConnect
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { [Self.slot].compactMap { $0 } }
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { .ready }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        KeyApprovalSession(attemptID: attemptID, isRefused: keyApprovalPins(profile) != [KeyApprovalServer.shownPin])
    }
}

private func keyApprovalPins(_ profile: VPNProfile) -> [String] {
    guard case .openConnect(let settings)? = profile.backendExtension else { return [] }
    return settings.serverPins.map(\.rawValue)
}

private final class KeyApprovalSession: EngineSession, Sendable {
    let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let attemptID: AttemptID
    private let isRefused: Bool

    init(attemptID: AttemptID, isRefused: Bool) {
        self.attemptID = attemptID
        self.isRefused = isRefused
        (events, continuation) = AsyncStream.makeStream()
    }

    func start(credentials: borrowing AttemptCredentials) async {
        if !isRefused { signInEvent("password-used") }
        continuation.yield(EngineEvent(attemptID: attemptID, kind: .failed(isRefused ? .pinMismatch : .gatewayUnreachable)))
    }
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        _ = consume response
        return .stalePrompt
    }
    func cancelChallenge(promptID: ChallengePromptID) async {}
    func stop() async { continuation.finish() }
}

@MainActor
private struct KeyApprovalApp: App {
    static var model: AppModel?

    var body: some Scene {
        MenuBarExtra {
            if let model = Self.model { PopoverView(model: model) }
        } label: {
            if let model = Self.model { MenuBarLabel(model: model) }
        }
        .menuBarExtraStyle(.window)
        Window(MainWindow.title, id: MainWindow.id) {
            if let model = Self.model { MainWindowView(model: model) }
        }
    }
}

/// Which pin a stored profile has.
enum KeyApprovalPin: Int {
    case noProfile, saved, shown, other

    init(_ profile: VPNProfile?) {
        guard let profile else { self = .noProfile; return }
        switch keyApprovalPins(profile) {
        case [KeyApprovalServer.savedPin]: self = .saved
        case [KeyApprovalServer.shownPin]: self = .shown
        default: self = .other
        }
    }
}

/// The production popover and window over one profile with the pin of an earlier
/// key and a saved password. Standard input opens the window ("window"),
/// changes the server's certificate ("server 1") and asks what is stored
/// ("stored").
@MainActor
func runKeyApprovalHost(_ folder: RehearsalFolder) throws {
    let gone = try endWithParent(owning: folder)
    let server = KeyApprovalServer()
    final class Prepared { var result: Result<(AppModel, ProfileID), any Error>? }
    let prepared = Prepared()
    Task { @MainActor in
        do { prepared.result = .success(try await prepareKeyApproval(folder, server)) } catch { prepared.result = .failure(error) }
    }
    while prepared.result == nil { RunLoop.main.run(mode: .default, before: Date().addingTimeInterval(0.05)) }
    guard let (model, changed) = try prepared.result?.get() else { throw AXObservationFailure.unavailable }
    let input = FileHandle.standardInput
    input.readabilityHandler = { handle in
        let data = handle.availableData
        guard !data.isEmpty else { handle.readabilityHandler = nil; return }
        for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
            let parts = line.split(separator: " ")
            if parts.count == 2, parts[0] == "server", let number = Int(parts[1]), let certificate = KeyApprovalServer.Certificate(rawValue: number) {
                server.show(certificate)
                signInEvent("server", number)
            } else if parts == ["window"] {
                Task { @MainActor in model.opensMainWindow = true }
            } else if parts == ["stored"] {
                Task { @MainActor in
                    // A change of the pin asks for a new check of the settings
                    // before it goes to the store, and that check ends only
                    // after the write, or after its refusal.
                    while model.settledReadinessGeneration != model.readinessGeneration { try? await Task.sleep(for: .milliseconds(10)) }
                    // Read from the store, not from the app's list of it.
                    guard let profiles = try? await model.profileStore.profiles() else { return }
                    signInEvent("changed-pin", KeyApprovalPin(profiles.first { $0.id == changed }).rawValue)
                    signInEvent("new-pin", KeyApprovalPin(profiles.first { $0.displayName == KeyApprovalServer.newName }).rawValue)
                    signInEvent("profiles", profiles.count)
                }
            }
        }
    }
    KeyApprovalApp.model = model
    NSApplication.shared.setActivationPolicy(.accessory)
    DispatchQueue.main.async { signInEvent("ready") }
    withExtendedLifetime((gone, input)) { KeyApprovalApp.main() }
}

@MainActor
private func prepareKeyApproval(_ folder: RehearsalFolder, _ server: KeyApprovalServer) async throws -> (AppModel, ProfileID) {
    guard let slot = KeyApprovalEngine.slot, let pin = ServerPin(rawValue: KeyApprovalServer.savedPin) else { throw AXObservationFailure.unavailable }
    let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: folder.store))
    try await store.load()
    let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
                                           username: VPNUsername(rawValue: "fixture-user"), serverPins: [pin], clientIdentityID: nil)
    let profile = try VPNProfile(displayName: KeyApprovalServer.profileName, backend: .openConnect,
                                 endpoints: [VPNEndpoint(host: KeyApprovalServer.host, port: 443)], backendExtension: .openConnect(settings))
    try await store.upsert(profile)
    // Only in this program's memory.
    let credentials = CredentialStore(backend: InMemoryCredentialBackend())
    try await credentials.save(profileID: profile.id, descriptor: slot, binding: CredentialBinding(profile: profile),
                               secret: SecretBytes(copying: Array("fixture-password".utf8)))
    let helper = RehearsalHelper()
    var parts = AppDependencies(
        profileStore: store, credentialStore: credentials, helperLeaseService: helper, helperStatusSource: helper,
        adapters: EngineAdapterRegistry(adapters: [KeyApprovalEngine()]), clock: ContinuousClock(), timeouts: .default
    )
    parts.lookAtServerKey = { server.look(at: $0) }
    let model = AppModel(dependencies: parts)
    await model.start()
    return (model, profile.id)
}
#endif
