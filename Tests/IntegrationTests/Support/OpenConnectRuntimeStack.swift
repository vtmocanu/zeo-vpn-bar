import CredentialStore
import CredentialStoreTestSupport
import Darwin
import EngineRunnerProtocol
import Foundation
import HelperClient
import ProfileStore
import RunnerTrust
import Testing
import VPNCore
import VPNRuntime
@testable import OpenConnectEngine
@testable import ZeoVPNBarUI
@testable import ZeoVPNHelperCore

struct LaneRunnerFixture: Sendable {
    let executable: URL
    let verifier: RunnerVerifier

    init(directory: URL) throws {
        let repository = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let built = repository.appendingPathComponent(".build/engine-test-driver/debug/OpenConnectEngineTestDriver")
        try #require(FileManager.default.isExecutableFile(atPath: built.path),
                     "Build the nested driver with task test:engine-driver before this journey")
        executable = directory.appendingPathComponent(EngineRunnerProtocolContract.executableName)
        try FileManager.default.copyItem(at: built, to: executable)
        _ = try Self.tool("/usr/bin/codesign", ["-f", "-s", "-", "--options", "runtime", "-i",
                                                RunnerCodeIdentity.runnerIdentifier, executable.path])
        let output = try Self.tool("/usr/bin/codesign", ["-dvvv", executable.path])
        let line = try #require(output.split(separator: "\n").first { $0.hasPrefix("CDHash=") })
        let hash = try #require(RunnerCodeDirectoryHash(hex: String(line.dropFirst(7))))
        // Native fixture evidence only; no assertion about the other slice.
        verifier = RunnerVerifier(identity: try RunnerCodeIdentity(teamID: nil,
                                                                 codeDirectoryHashes: [.arm64: hash, .x86_64: hash]))
        try verifier.verifyStagedExecutable(at: executable)
    }

    private static func tool(_ executable: String, _ arguments: [String]) throws -> String {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        try #require(process.terminationStatus == 0, "Fixture signing tool failed")
        return String(decoding: output, as: UTF8.self)
    }
}

@MainActor
final class LaneProfileSentinels {
    struct Values {
        let login: Data
        let passphrase: Data
        let cookie: Data
        let answer: Data
        let usesIdentity: Bool
        var all: [Data] { [login, passphrase, cookie, answer] }
    }
    var profiles: [ProfileID: Values] = [:]
}

/// Real app-to-helper engine graph. Only root-only EngineEnvironment seams
/// are injected; auth and tunnel parsing both execute in real child runners.
struct OpenConnectRuntimeStack {
    let sandbox: HelperSandbox
    let processes: LaneProcesses
    let interfaces: LaneInterfaces
    let profileStore: ProfileStore
    let coordinator: RuntimeCoordinator
    let profileID: ProfileID
    let credentials: CredentialStore
    let adapter: OpenConnectAdapter
    let paths: ProfileStorePaths
    let client: PrivilegedHelperClient
    let model: AppModel
    let arguments: ChildArgumentCapture
    let events: EngineEventCapture
    let tunnelFrames: TunnelFrameCapture
    let identityFiles: LaneIdentityFileSystem
    let sentinels: LaneProfileSentinels
    #if ZEOVPN_ROUTE_SLICE
    /// The route-slice helper's in-memory routing table.
    var routes: IntegrationRouteTable?
    #endif

    @MainActor
    static func make(
        gateway: EngineGateway,
        makeProfileStore: (ProfileStorePaths) -> ProfileStore = { ProfileStore(paths: $0) },
        makeLooker: ((AuthRunnerLauncher) -> ServerKeyLooker)? = nil
    ) async throws -> OpenConnectRuntimeStack {
        let interfaces = LaneInterfaces()
        let arguments = ChildArgumentCapture()
        let events = EngineEventCapture()
        let tunnelFrames = TunnelFrameCapture()
        let identityFiles = LaneIdentityFileSystem()
        // The closure constructs environment and records its shared process
        // seam once, before coordinator startup can request a range sweep.
        final class ProcessBox: @unchecked Sendable {
            var value: LaneProcesses?
            var fixture: LaneRunnerFixture?
            #if ZEOVPN_ROUTE_SLICE
            var routes: IntegrationRouteTable?
            #endif
        }
        let box = ProcessBox()
        let sandbox = try HelperSandbox(fileSystem: identityFiles, engineEnvironment: { base in
            let directory = URL(fileURLWithPath: base)
            let fixture = try LaneRunnerFixture(directory: directory)
            let processes = LaneProcesses(verifier: fixture.verifier, arguments: arguments)
            box.value = processes
            box.fixture = fixture
            let anchor = directory.appendingPathComponent("stage")
            try FileManager.default.createDirectory(at: anchor, withIntermediateDirectories: false,
                attributes: [.posixPermissions: NSNumber(value: 0o755)])
            var environment = EngineEnvironment(
                staging: RunnerStager(source: fixture.executable.path,
                    directory: anchor.appendingPathComponent("runners").path,
                    owner: getuid(), group: getgid(), anchor: anchor.path,
                    verifier: { fixture.verifier }),
                interfaces: interfaces, addresses: LaneAddressTable(), directory: LaneIdentityDirectory(),
                processes: processes, channels: CapturingTunnelChannels(capture: tunnelFrames), scheduler: ThreadEngineScheduler()
            )
            environment.networkServices = IntegrationNetworkServices()
            #if ZEOVPN_ROUTE_SLICE
            // A route-slice helper proves its gateway's route and applies
            // pushed routes before it reports up.
            let presence = IntegrationInterfacePresence(interfaces: interfaces)
            let routes = IntegrationRouteTable(isOpen: { presence.isOpen(index: $0) })
            box.routes = routes
            environment.routes = routes
            environment.interfacePresence = presence
            environment.networkSnapshot = IntegrationNetworkSnapshot()
            #endif
            return environment
        })
        let processes = try #require(box.value)
        let base = URL(fileURLWithPath: sandbox.base)
        let fixture = try #require(box.fixture)
        let launcher = AuthRunnerLauncher(executable: fixture.executable, verifier: fixture.verifier,
            didSpawn: { arguments.capture($0, role: "auth") })
        let paths = ProfileStorePaths(baseDirectory: base.appendingPathComponent("app"))
        let store = makeProfileStore(paths)
        try await store.load()
        let credentials = CredentialStore(backend: InMemoryCredentialBackend())
        let adapter = OpenConnectAdapter(profileStore: store, paths: paths, launcher: launcher)
        let client = try sandbox.client()
        try await client.negotiate()
        var dependencies = AppDependencies(
            profileStore: store, credentialStore: credentials, helperLeaseService: client,
            helperStatusSource: LaneHelperStatusSource(client: client),
            adapters: EngineAdapterRegistry(adapters: [CapturingAdapter(wrapped: adapter, capture: events)]),
            clock: ContinuousClock(), timeouts: .default, engineService: client)
        if let looker = makeLooker?(launcher) { dependencies.lookAtServerKey = { await looker.look(at: $0) } }
        let model = AppModel(dependencies: dependencies)
        var world = OpenConnectRuntimeStack(sandbox: sandbox, processes: processes, interfaces: interfaces,
            profileStore: store, coordinator: model.coordinator, profileID: IntegrationFixtures.idA,
            credentials: credentials, adapter: adapter, paths: paths, client: client, model: model,
            arguments: arguments, events: events, tunnelFrames: tunnelFrames, identityFiles: identityFiles,
            sentinels: LaneProfileSentinels())
        #if ZEOVPN_ROUTE_SLICE
        world.routes = box.routes
        #endif
        try await world.addProfile(gateway: gateway, id: world.profileID)
        await model.start()
        return world
    }

    @MainActor
    func addProfile(
        gateway: EngineGateway, id: ProfileID,
        engineProtocol: OpenConnectProtocol = .anyConnect, identity: ClientIdentityID? = nil,
        endpoints: [VPNEndpoint]? = nil, pins: [ServerPin]? = nil
    ) async throws {
        let settings = try OpenConnectSettings(engineProtocol: engineProtocol,
            gpEntry: engineProtocol == .globalProtect ? .gateway : nil, authGroup: nil,
            username: VPNUsername(rawValue: "fixture-user"), serverPins: pins ?? [gateway.pin], clientIdentityID: identity)
        let profile = try VPNProfile(id: id, displayName: id == profileID ? "Profile A" : "Profile B", backend: .openConnect,
            endpoints: endpoints ?? [gateway.endpoint], backendExtension: .openConnect(settings))
        try await profileStore.upsert(profile)
        sentinels.profiles[id] = .init(login: Data(gateway.loginSecret.utf8),
            passphrase: Data(gateway.certificateSecret.utf8), cookie: Data(gateway.cookieSecret.utf8),
            answer: Data(gateway.answerSecret.utf8), usesIdentity: identity != nil)
        for slot in adapter.credentialSlots(for: profile) {
            let secret = slot.id == OpenConnectAdapter.certificatePassphrase ? gateway.certificateSecret : gateway.loginSecret
            try await credentials.save(profileID: id, descriptor: slot, binding: CredentialBinding(profile: profile),
                                       secret: SecretBytes(copying: Array(secret.utf8)))
        }
        await model.reloadLists()
        await model.reloadReadiness()
    }

    /// For a journey that searches everything after its disconnect: what exists
    /// only while the tunnel is up, which is the app's connected state and the
    /// files on disk. The recordings keep growing and wait for the full search.
    func auditConnectedState(encryptedCopies: [URL: Data] = [:]) async throws {
        // The app's own copy of the state follows the coordinator's.
        try #require(await eventually { await MainActor.run { model.runtimeStates[profileID]?.isConnected == true } })
        let (profiles, viewState, isConnected) = await MainActor.run {
            (sentinels.profiles, SentinelScanner.text((model.runtimeStates, model.connectionDetails)),
             model.runtimeStates[profileID]?.isConnected == true && model.connectionDetails[profileID]?.interfaceName != nil)
        }
        #expect(isConnected, "The searched view state is not that of a connected VPN")
        let secrets = profiles.values.flatMap(\.all)
        try SentinelScanner.check(viewState, absent: secrets + Set(encryptedCopies.values), name: "connected app view-state mirrors")
        let checked = try Self.auditFiles(under: URL(fileURLWithPath: sandbox.base), secrets: secrets, encryptedCopies: encryptedCopies)
        #expect(checked == Set(encryptedCopies.keys))
    }

    /// Searches every file below a directory, of which there must be some, and
    /// returns the encrypted copies it met.
    private static func auditFiles(under directory: URL, secrets: [Data], encryptedCopies: [URL: Data]) throws -> Set<URL> {
        let enumerator = try #require(FileManager.default.enumerator(at: directory,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey]))
        var files = 0
        var checkedEncrypted: Set<URL> = []
        while let file = enumerator.nextObject() as? URL {
            let kind = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            try #require(kind.isSymbolicLink != true, "Unexpected symlink in the owned persistence capture")
            guard kind.isRegularFile == true else { continue }
            let bytes = try Data(contentsOf: file)
            files += 1
            if let encrypted = encryptedCopies[file] {
                checkedEncrypted.insert(file)
                #expect(bytes == encrypted)
                #expect(SentinelScanner.carries(bytes, encrypted))
                try SentinelScanner.check(bytes, absent: secrets, name: "encrypted identity file")
            } else {
                try SentinelScanner.check(bytes, absent: secrets + Set(encryptedCopies.values), name: "persistent file")
            }
        }
        #expect(files > 0)
        return checkedEncrypted
    }

    /// Not on the main actor: the search takes seconds under the sanitizer, and
    /// every UI test would wait for it. Only the app's own state is read there.
    func auditSentinels(encryptedCopies: [URL: Data] = [:]) async throws {
        let (profiles, viewState) = await MainActor.run {
            (sentinels.profiles, SentinelScanner.text((model.runtimeStates, model.connectionDetails)))
        }
        let values = Array(profiles.values)
        let logins = values.map(\.login)
        let passphrases = values.map(\.passphrase)
        let cookies = values.map(\.cookie)
        let answers = values.map(\.answer)
        let identityMarkers = Array(Set(encryptedCopies.values))
        let all = values.flatMap(\.all) + identityMarkers
        let exchanges = sandbox.wire.exchanges
        try #require(!exchanges.isEmpty)
        var sawStart = false
        for exchange in exchanges {
            try SentinelScanner.check(exchange.request, absent: logins + answers, name: "helper request")
            if exchange.operation == .engineStart {
                sawStart = true
                let document = try #require(try JSONSerialization.jsonObject(with: exchange.request) as? [String: Any])
                let payload = try #require(document["payload"] as? [String: Any])
                let id = try #require((payload["profileID"] as? String).flatMap(ProfileID.init(rawValue:)))
                let expected = try #require(profiles[id])
                #expect(SentinelScanner.carries(exchange.request, expected.cookie))
                for other in cookies where other != expected.cookie {
                    #expect(!SentinelScanner.carries(exchange.request, other))
                }
                if expected.usesIdentity {
                    #expect(SentinelScanner.carries(exchange.request, expected.passphrase))
                    for marker in identityMarkers { #expect(SentinelScanner.carries(exchange.request, marker)) }
                } else {
                    try SentinelScanner.check(exchange.request, absent: passphrases + identityMarkers,
                                              name: "helper start without certificate")
                }
            } else {
                try SentinelScanner.check(exchange.request, absent: all, name: "non-start helper request")
            }
            if let response = exchange.response {
                try SentinelScanner.check(response, absent: all, name: "helper response")
            } else {
                #expect(exchange.transportErrorCode != nil, "Absent helper response lacks a transport error")
            }
        }
        if sawStart {
            try #require(!tunnelFrames.commands.isEmpty && !tunnelFrames.events.isEmpty)
            for frame in tunnelFrames.commands {
                let value = try JSONSerialization.jsonObject(with: frame) as? [String: Any]
                let isStart = value?["type"] as? String == "tunnelStart"
                try SentinelScanner.check(frame, absent: isStart ? logins + answers + identityMarkers : all,
                                          name: "tunnel command")
                if isStart {
                    #expect(cookies.filter { SentinelScanner.carries(frame, $0) }.count == 1)
                    if !identityMarkers.isEmpty {
                        #expect(passphrases.filter { SentinelScanner.carries(frame, $0) }.count == 1)
                    }
                }
            }
            for frame in tunnelFrames.events {
                try SentinelScanner.check(frame, absent: all, name: "validated tunnel event")
            }
        } else {
            #expect(tunnelFrames.commands.isEmpty && tunnelFrames.events.isEmpty)
        }
        let childRecords = arguments.records
        try #require(!childRecords.isEmpty)
        for child in childRecords {
            #expect(child.error == nil, "Kernel argv/environment capture failed for \(child.role)")
            let bytes = try #require(child.bytes)
            try SentinelScanner.check(bytes, absent: all, name: "child argv/environment")
            #expect(bytes.range(of: Data((child.role == "auth" ? "auth" : "tunnel").utf8)) != nil)
        }
        try #require(!events.events.isEmpty)
        try SentinelScanner.check(SentinelScanner.text(events.events), absent: all, name: "runtime engine events")
        try SentinelScanner.check(viewState, absent: all, name: "app view-state mirrors")
        let diagnosticEvents = events.events.compactMap { event -> [EngineDiagnosticLine]? in
            if case .diagnosticsUpdated(let diagnostics) = event.kind { return diagnostics.localWindow + diagnostics.helperWindow }
            return nil
        }
        if !diagnosticEvents.isEmpty {
            try SentinelScanner.check(SentinelScanner.text(diagnosticEvents), absent: all, name: "diagnostics")
        }
        let checkedEncrypted = try Self.auditFiles(under: URL(fileURLWithPath: sandbox.base), secrets: values.flatMap(\.all),
                                                   encryptedCopies: encryptedCopies)
        // The app goes on during the search, so its state may have changed.
        let lastViewState = await MainActor.run { SentinelScanner.text((model.runtimeStates, model.connectionDetails)) }
        try SentinelScanner.check(lastViewState, absent: all, name: "app view-state mirrors after the search")
        #expect(checkedEncrypted == Set(encryptedCopies.keys))
        #expect(processes.unknownPIDPolls.isEmpty)
    }
}

/// OS service registration is a fixture assertion, explicitly separate from
/// the real health call through the in-process client/router.
struct LaneHelperStatusSource: HelperStatusSource {
    let client: PrivilegedHelperClient
    func observe() async -> HelperObservation {
        guard let health = try? await client.health() else {
            return HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted)
        }
        return HelperObservation(registration: .enabled,
            probe: .healthy(mode: health.mode, activeLeaseCount: health.activeLeaseCount))
    }
    func register() async -> HelperRegistrationResult { .failed }
    @MainActor func openSystemSettings() {}
}

/// No DNS servers and no routers: no tunnel address is refused.
struct IntegrationNetworkServices: NetworkServiceReader {
    func addresses() throws(NetworkServiceAddresses.Unreadable) -> Set<IPAddressLiteral> { [] }
}
