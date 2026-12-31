import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime

/// PRD "Secret handling limits" and "Validation strategy: secret sentinel scan
/// over serialized state, logs, errors, and diagnostic descriptions"; brief D2
/// closed values, D3 fake confinement, D12 hygiene.
@Suite("Acceptance: secret and content hygiene", .timeLimit(.minutes(1)))
struct HygieneAcceptanceTests {
    private static let renamedA = "Profile A Renamed"
    private static let forged = "\u{1b}[2J\nFORGED"

    private static var scanner: Acceptance.LeakScanner {
        var scanner = Acceptance.LeakScanner()
        scanner.secrets = [
            .init(label: "savedA", bytes: Acceptance.savedA),
            .init(label: "savedB", bytes: Acceptance.savedB),
            .init(label: "replacementA", bytes: Acceptance.replacementA),
            .init(label: "typedB", bytes: Acceptance.typedB),
            .init(label: "capability", bytes: Acceptance.Helper.capabilityPattern),
        ]
        scanner.texts = [
            ("nameA", Acceptance.nameA),
            ("nameB", Acceptance.nameB),
            ("renamedA", renamedA),
            ("hostA", Acceptance.hostA),
            ("hostB", Acceptance.hostB),
            ("escape", "\u{1b}"),
            ("forged", "FORGED"),
        ]
        return scanner
    }

    private static var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Acceptance
            .deletingLastPathComponent() // VPNRuntimeTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent()
    }

    private static func swiftFiles(under relative: String) throws -> [(URL, String)] {
        let root = repositoryRoot.appendingPathComponent(relative, isDirectory: true)
        guard let walker = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil) else { return [] }
        var files: [(URL, String)] = []
        for case let url as URL in walker where url.pathExtension == "swift" {
            files.append((url, try String(contentsOf: url, encoding: .utf8)))
        }
        return files
    }

    // MARK: Positive controls

    @Test("control: the scanner detects a planted secret in text, reflection, and file bytes")
    func scannerDetectsPlantedCopies() throws {
        struct Leaky { let bytes: [UInt8]; let label: String }
        let scanner = Self.scanner
        let leaky = Leaky(bytes: Acceptance.savedA, label: "profile \(Acceptance.nameB) at \(Acceptance.hostB)")
        let rendered = Acceptance.LeakScanner.renderings(leaky).joined(separator: "\n")
        let hits = Set(scanner.hits(inText: rendered))
        #expect(hits.isSuperset(of: ["savedA", "nameB", "hostB"]))
        #expect(!hits.contains("savedB"))

        let reflectedOnly = Acceptance.LeakScanner.renderings(Leaky(bytes: Acceptance.Helper.capabilityPattern, label: "x"))[2]
        #expect(scanner.hits(inText: reflectedOnly).contains("capability"))

        #expect(Set(scanner.hits(inText: Self.forged)) == ["escape", "forged"])

        let file = Data(Data(Acceptance.replacementA).base64EncodedString().utf8)
        #expect(scanner.hits(inData: file) == ["replacementA"])
        #expect(scanner.hits(inData: Data(Acceptance.typedB)) == ["typedB"])
        #expect(scanner.hits(inData: Data("{\"a\":1}".utf8)).isEmpty)
    }

    @Test("control: the source scans detect a planted forbidden call and a planted engine conformance")
    func sourceScansDetectPlantedCode() {
        let planted = """
        let text = String(decoding: bytes, as: UTF8.self)
        // print("comments are ignored")
        final class Leaky: EngineAdapter, Sendable {
        public protocol EngineAdapter: Sendable {
        extension Stub: EngineSession {}
        """
        #expect(Acceptance.forbiddenCalls(in: planted, tokens: ["String(decoding", "print("]).count == 1)
        #expect(Acceptance.engineConformances(in: planted).count == 2)
    }

    // MARK: Emitted values and files

    @Test("no emitted state, error, cleanup summary, or store file carries a secret, name, host, or control text")
    func emittedValuesAndFilesAreClean() async throws {
        let engine = Acceptance.Engine(descriptors: [
            Acceptance.descriptor(Acceptance.loginPassword),
            Acceptance.descriptor(Acceptance.certificatePassphrase),
        ])
        let world = try await Acceptance.World.make(engine: engine)
        var errors: [Acceptance.RuntimeErrorCapture] = []
        let secondSlot = Acceptance.certificatePassphrase
        try await world.seed(Acceptance.savedA, Acceptance.idA)
        try await world.seed(Acceptance.savedA, Acceptance.idA, secondSlot)
        try await world.seed(Acceptance.savedB, Acceptance.idB, secondSlot)

        // A: replace with a persistence warning, retry, then a quiescing release.
        let a1 = try await world.coordinator.connect(profileID: Acceptance.idA, promptingFor: [Acceptance.loginPassword])
        await world.reach(Acceptance.idA) { $0.accIsWaitingForCredentials }
        try await world.store.upsert(Acceptance.profileA.renamed(to: Self.renamedA))
        errors.append(await Acceptance.runtimeError {
            try await world.coordinator.submitCredential(
                profileID: Acceptance.idA, attemptID: AttemptID(), slotID: Acceptance.loginPassword,
                secret: SecretBytes(copying: Acceptance.replacementA), remember: true
            )
        })
        errors.append(await Acceptance.runtimeError {
            try await world.coordinator.submitCredential(
                profileID: Acceptance.idA, attemptID: a1, slotID: Acceptance.privateKeyPassphrase,
                secret: SecretBytes(copying: Acceptance.replacementA), remember: true
            )
        })
        try await world.coordinator.submitCredential(
            profileID: Acceptance.idA, attemptID: a1, slotID: Acceptance.loginPassword,
            secret: SecretBytes(copying: Acceptance.replacementA), remember: true
        )
        let sessionA = await world.startedSession(a1)
        world.backend.setWriteFailure(-25308)
        sessionA?.emit(.authenticated)
        sessionA?.emit(.connected)
        await world.reach(Acceptance.idA) { if case .connectedWithPersistenceWarning = $0 { return true } else { return false } }
        world.backend.setWriteFailure(nil)
        errors.append(await Acceptance.runtimeError {
            try await world.coordinator.retryCredentialPersistence(profileID: Acceptance.idA, attemptID: a1)
        })
        errors.append(await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) })
        world.helper.scriptRemove(.fail(.protocolError(.quiescing)))
        await world.coordinator.disconnect(profileID: Acceptance.idA)
        errors.append(await Acceptance.runtimeError { try await world.coordinator.retryCleanup(profileID: Acceptance.idA) })

        // B: typed secret, engine challenge, then an engine exit.
        let b1 = try await world.coordinator.connect(profileID: Acceptance.idB)
        await world.reach(Acceptance.idB) { $0.accIsWaitingForCredentials }
        try await world.coordinator.submitCredential(
            profileID: Acceptance.idB, attemptID: b1, slotID: Acceptance.loginPassword,
            secret: SecretBytes(copying: Acceptance.typedB), remember: true
        )
        let sessionB = await world.startedSession(b1)
        sessionB?.emit(.authenticationChallenge(GatewayAuthFormFixture.challenge))
        sessionB?.emit(.authenticated)
        sessionB?.emit(.connected)
        await world.reach(Acceptance.idB) { $0 == .connected(b1) }
        sessionB?.emit(.exited(status: Int32.min))
        await world.reach(Acceptance.idB) { $0.accIsFailed }

        // A: locked Keychain, cancelled; then rejection.
        world.backend.setReadLocked(true)
        let a2 = try await world.coordinator.connect(profileID: Acceptance.idA)
        await world.reach(Acceptance.idA) { $0 == .waitingForCredentialAccess(a2) }
        await world.coordinator.disconnect(profileID: Acceptance.idA)
        world.backend.setReadLocked(false)
        errors.append(await Acceptance.runtimeError {
            try await world.coordinator.retryCredentialAccess(profileID: Acceptance.idA, attemptID: a2)
        })
        let a3 = try await world.coordinator.connect(profileID: Acceptance.idA)
        let sessionA3 = await world.startedSession(a3)
        sessionA3?.emit(.authenticationRejected)
        await world.reach(Acceptance.idA) { $0 == .failed(.authenticationRejected) }

        // Delete A with a failing credential sweep and a failing lease recovery.
        world.helper.scriptCreate(.appliedButReplyLost, .fail(.protocolError(.conflict)))
        errors.append(await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) })
        await world.reach(Acceptance.idA) { $0.accIsFailed }
        world.backend.setDeleteFailure(-25308)
        world.helper.scriptRecover(.fail(.protocolError(.conflict)))
        errors.append(await Acceptance.runtimeError { try await world.coordinator.deleteProfile(id: Acceptance.idA) })
        errors.append(await Acceptance.runtimeError { _ = try await world.coordinator.connect(profileID: Acceptance.idA) })
        world.backend.setDeleteFailure(nil)
        let next = try await world.restarted()
        errors.append(await Acceptance.runtimeError { try await next.coordinator.resumeCleanup() })
        errors.append(await Acceptance.runtimeError { _ = try await next.coordinator.connect(profileID: ProfileID()) })

        // The scan must cover every kind of emitted value, or it proves nothing.
        let states = world.log.all.map(\.1) + next.log.all.map(\.1)
        let summaries = states.compactMap(\.accCleanupSummary)
        #expect(states.contains { if case .connectedWithPersistenceWarning = $0 { return true } else { return false } })
        #expect(states.contains { if case .waitingForCredentialAccess = $0 { return true } else { return false } })
        #expect(states.contains(.failed(.processExited(status: Int32.min))))
        #expect(!summaries.isEmpty)
        #expect(errors.contains { if case .runtime = $0 { return true } else { return false } })

        let scanner = Self.scanner
        var findings: [String] = []
        for (index, state) in states.enumerated() {
            for text in Acceptance.LeakScanner.renderings(state) {
                findings += scanner.hits(inText: text).map { "state[\(index)]: \($0)" }
            }
            #expect(!String(describing: state).contains("\n"), "state \(index) renders across lines")
        }
        for (index, error) in errors.enumerated() {
            for text in Acceptance.LeakScanner.renderings(error) {
                findings += scanner.hits(inText: text).map { "error[\(index)]: \($0)" }
            }
        }
        for (index, summary) in summaries.enumerated() {
            for text in Acceptance.LeakScanner.renderings(summary) {
                findings += scanner.hits(inText: text).map { "summary[\(index)]: \($0)" }
            }
        }
        #expect(findings.isEmpty, "\(findings)")

        // Files: no secret or capability anywhere; the manifest also carries no
        // display name or host (profiles.json legitimately holds those).
        let files = world.filesOnDisk()
        #expect(files.contains { $0.0.lastPathComponent == "cleanup-manifest.json" })
        var fileFindings: [String] = []
        var secretsOnly = scanner
        secretsOnly.texts = []
        for (url, data) in files {
            let isManifest = url.lastPathComponent.hasPrefix("cleanup-manifest")
            let hits = isManifest ? scanner.hits(inData: data) : secretsOnly.hits(inData: data)
            fileFindings += hits.map { "\(url.lastPathComponent): \($0)" }
            #expect(data.firstIndex(of: 0x1B) == nil, "\(url.lastPathComponent) holds ESC")
        }
        #expect(fileFindings.isEmpty, "\(fileFindings)")
    }

    // MARK: Source-level confinement

    @Test("VPNRuntime sources never stringify, print, log, or read process environment")
    func runtimeSourcesAvoidForbiddenCalls() throws {
        let tokens = [
            "String(decoding", "String(data:", "String(bytes:", "String(cString", "print(", "debugPrint(",
            "dump(", "NSLog", "os_log", "Logger(", "import os", "import OSLog", "ProcessInfo", "getenv",
            "CommandLine", "FileHandle.standardError",
        ]
        let files = try Self.swiftFiles(under: "Sources/VPNRuntime")
        #expect(files.count >= 5, "the runtime sources were not found; the scan would be vacuous")
        var findings: [String] = []
        for (url, source) in files {
            findings += Acceptance.forbiddenCalls(in: source, tokens: tokens).map { "\(url.lastPathComponent): \($0)" }
        }
        #expect(findings.isEmpty, "\(findings)")
    }

    @Test("only the two engines' adapters and sessions, and the demo's pretend ones, ship in production sources")
    func noEngineShipsInSources() throws {
        let files = try Self.swiftFiles(under: "Sources")
        #expect(files.contains { $0.0.lastPathComponent == "EngineAdapter.swift" }, "scan root is wrong")
        let allowed: Set<String> = [
            "Sources/OpenConnectEngine/OpenConnectEngine.swift: public struct OpenConnectAdapter: EngineAdapter {",
            "Sources/OpenConnectEngine/OpenConnectSession.swift: actor OpenConnectSession: EngineSession {",
            "Sources/OpenVPNEngine/OpenVPNAdapter.swift: public struct OpenVPNAdapter: EngineAdapter {",
            "Sources/OpenVPNEngine/OpenVPNSession.swift: actor OpenVPNSession: EngineSession {",
            // They start no process and open no connection.
            "Sources/ZeoVPNBar/Demo/DemoEngine.swift: struct DemoEngine: EngineAdapter {",
            "Sources/ZeoVPNBar/Demo/DemoEngine.swift: private actor DemoSession: EngineSession {",
        ]
        var findings: [String] = []
        var matched: Set<String> = []
        for (url, source) in files {
            let path = String(url.path.dropFirst(Self.repositoryRoot.path.count + 1))
            for line in Acceptance.engineConformances(in: source) {
                let found = "\(path): \(line.trimmingCharacters(in: .whitespaces))"
                if allowed.contains(found) {
                    #expect(matched.insert(found).inserted, "duplicate allowed conformance")
                } else { findings.append("\(path): \(line)") }
            }
        }
        #expect(matched == allowed, "allowlist must positively match every type it names")
        #expect(findings.isEmpty, "\(findings)")
    }
}
