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

/// Real app-to-helper engine graph. Only root-only EngineEnvironment seams
/// are injected; auth and tunnel parsing both execute in real child runners.
struct OpenConnectRuntimeStack {
    let sandbox: HelperSandbox
    let processes: LaneProcesses
    let interfaces: LaneInterfaces
    let profileStore: ProfileStore
    let coordinator: RuntimeCoordinator
    let profileID: ProfileID

    static func make(gateway: EngineGateway) async throws -> OpenConnectRuntimeStack {
        let interfaces = LaneInterfaces()
        // The closure constructs environment and records its shared process
        // seam once, before coordinator startup can request a range sweep.
        final class ProcessBox: @unchecked Sendable {
            var value: LaneProcesses?
            var fixture: LaneRunnerFixture?
        }
        let box = ProcessBox()
        let sandbox = try HelperSandbox(engineEnvironment: { base in
            let directory = URL(fileURLWithPath: base)
            let fixture = try LaneRunnerFixture(directory: directory)
            let processes = LaneProcesses(verifier: fixture.verifier)
            box.value = processes
            box.fixture = fixture
            let anchor = directory.appendingPathComponent("stage")
            try FileManager.default.createDirectory(at: anchor, withIntermediateDirectories: false,
                attributes: [.posixPermissions: NSNumber(value: 0o755)])
            return EngineEnvironment(
                staging: RunnerStager(source: fixture.executable.path,
                    directory: anchor.appendingPathComponent("runners").path,
                    owner: getuid(), group: getgid(), anchor: anchor.path,
                    verifier: { fixture.verifier }),
                interfaces: interfaces, addresses: LaneAddressTable(), directory: LaneIdentityDirectory(),
                processes: processes, channels: SocketTunnelChannels(), scheduler: ThreadEngineScheduler()
            )
        })
        let processes = try #require(box.value)
        let base = URL(fileURLWithPath: sandbox.base)
        let fixture = try #require(box.fixture)
        let launcher = AuthRunnerLauncher(executable: fixture.executable, verifier: fixture.verifier)
        let paths = ProfileStorePaths(baseDirectory: base.appendingPathComponent("app"))
        let store = ProfileStore(paths: paths)
        try await store.load()
        let profileID = IntegrationFixtures.idA
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil,
            username: VPNUsername(rawValue: "fixture-user"), serverPins: [gateway.pin], clientIdentityID: nil)
        let profile = try VPNProfile(id: profileID, displayName: "Profile A", backend: .openConnect,
            endpoints: [gateway.endpoint], backendExtension: .openConnect(settings))
        try await store.upsert(profile)
        let credentials = CredentialStore(backend: InMemoryCredentialBackend())
        let adapter = OpenConnectAdapter(profileStore: store, paths: paths, launcher: launcher)
        let slot = try #require(adapter.credentialSlots(for: profile).first)
        try await credentials.save(profileID: profileID, descriptor: slot,
                                   secret: SecretBytes(copying: Array(EngineGateway.password.utf8)))
        let client = try sandbox.client()
        try await client.negotiate()
        let runtime = RuntimeCoordinator(profileStore: store, credentialStore: credentials,
            helper: client, engineService: client, adapters: EngineAdapterRegistry(adapters: [adapter]))
        return OpenConnectRuntimeStack(sandbox: sandbox, processes: processes, interfaces: interfaces,
                                       profileStore: store, coordinator: runtime, profileID: profileID)
    }

}
