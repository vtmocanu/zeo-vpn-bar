import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Counts lease calls while forwarding to the wrapped service.
private final class CountingLeaseService: HelperLeaseService, @unchecked Sendable {
    private let wrapped: any HelperLeaseService
    private let lock = NSLock()
    private var total = 0

    init(_ wrapped: any HelperLeaseService) {
        self.wrapped = wrapped
    }

    var count: Int { lock.withLock { total } }

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        lock.withLock { total += 1 }
        return await wrapped.leaseCreate(profileID: profileID, operationID: operationID)
    }

    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome {
        lock.withLock { total += 1 }
        return await wrapped.leaseRemove(profileID: profileID, leaseID: leaseID, capability: capability)
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        lock.withLock { total += 1 }
        return await wrapped.leaseRecover(profileID: profileID, operationID: operationID)
    }
}

/// Brief D11: production honesty, rendering, source hygiene, and sentinels.
@Suite("Honesty and hygiene", .timeLimit(.minutes(1)))
@MainActor
struct HonestyAndHygieneTests {
    // MARK: Production honesty (D11.5)

    @Test("the production graph offers no Connect, no credential fields, and no prompt; a direct connect makes no helper call")
    func productionIsHonest() async throws {
        let production = AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase()))
        let counting = CountingLeaseService(production.helperLeaseService)
        let model = AppModel(dependencies: AppDependencies(
            profileStore: production.profileStore,
            credentialStore: production.credentialStore,
            helperLeaseService: counting,
            helperStatusSource: production.helperStatusSource,
            adapters: production.adapters,
            clock: production.clock,
            timeouts: production.timeouts
        ))
        await model.start()
        #expect(model.helperStatus == .notIncludedInThisBuild)

        for backend in VPNBackend.allCases {
            let editor = ProfileEditor(model: model, mode: .create)
            editor.draft = ProfileDraft(displayName: UIText.backend(backend), backend: backend, endpoints: [.init(host: "vpn.example.com", port: "443")])
            #expect(await editor.save())
        }
        #expect(model.profiles.count == VPNBackend.allCases.count)

        for profile in model.profiles {
            #expect(model.connectControl(for: profile) == .notInstalled(profile.backend))
            #expect(model.credentialSlots[profile.id] == [])
            await model.connect(profile.id)
            #expect(model.promptedSlots(profile.id).isEmpty)
            await #expect(throws: RuntimeError.backendNotInstalled(profile.backend)) {
                try await model.coordinator.connect(profileID: profile.id)
            }
        }
        #expect(counting.count == 0)
        #expect(model.runtimeStates.values.allSatisfy { $0 == .disconnected })
    }

    // MARK: Rendering (D11.1)

    @Test("the display sanitizer replaces separators, controls, and format characters")
    func sanitizer() {
        #expect(DisplayText.sanitize("Profile A\u{2028}Profile B") == "Profile A\u{FFFD}Profile B")
        #expect(DisplayText.sanitize("A\u{2029}B\u{7}C\u{202E}D\u{200B}E") == "A\u{FFFD}B\u{FFFD}C\u{FFFD}D\u{FFFD}E")
        #expect(DisplayText.sanitize("Café VPN 1") == "Café VPN 1")
    }

    // MARK: Source hygiene (D11.4)

    private struct Rule {
        let name: String
        let matches: (String) -> Bool
        /// Paths relative to `Sources/ZeoVPNBar` where the token is allowed.
        let allowedIn: Set<String>
    }

    private static func token(_ token: String, allowedIn: Set<String> = []) -> Rule {
        Rule(name: token, matches: { $0.contains(token) }, allowedIn: allowedIn)
    }

    private static let engineConformance = try! NSRegularExpression(
        pattern: #"(class|struct|enum|actor|extension)\s+\w+[^{\n]*:[^{\n]*\bEngineAdapter\b"#
    )

    private static let rules: [Rule] = [
        token("InMemoryCredentialBackend"),
        token("InProcessTransport"),
        token("#if DEBUG"),
        token("print("),
        token("Logger"),
        token("os_log"),
        token("NSLog"),
        token("String(decoding"),
        token("UserDefaults"),
        token("@AppStorage"),
        token("cleanupSteps:"),
        token("markCleanupStep"),
        token("removeCleanupEntry"),
        token("recordLeaseIntent"),
        token("clearLeaseIntent"),
        token("SMAppService", allowedIn: ["Helper/LiveHelperStatusSource.swift"]),
        token("ServiceManagement", allowedIn: ["Helper/LiveHelperStatusSource.swift"]),
        token(".utf8", allowedIn: ["Credentials/SecretEntry.swift"]),
        Rule(
            name: "EngineAdapter conformance",
            matches: { text in
                engineConformance.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
            },
            allowedIn: []
        ),
    ]

    private static func violations(_ files: [String: String]) -> [String] {
        var found: [String] = []
        for (path, text) in files.sorted(by: { $0.key < $1.key }) {
            for rule in rules where !rule.allowedIn.contains(path) && rule.matches(text) {
                found.append("\(path): \(rule.name)")
            }
        }
        return found
    }

    private static func uiSources() throws -> [String: String] {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ZeoVPNBar", isDirectory: true)
        let enumerator = try #require(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil))
        var files: [String: String] = [:]
        for case let url as URL in enumerator where url.pathExtension == "swift" {
            let relative = String(url.standardizedFileURL.path.dropFirst(root.standardizedFileURL.path.count + 1))
            files[relative] = try String(contentsOf: url, encoding: .utf8)
        }
        return files
    }

    @Test("UI sources contain no fake, debug gate, logging, defaults, manifest writes, or stray secret conversion")
    func sourceScan() throws {
        let files = try Self.uiSources()
        #expect(files.count > 10)
        #expect(files["Credentials/SecretEntry.swift"] != nil)
        #expect(files["Helper/LiveHelperStatusSource.swift"] != nil)
        #expect(Self.violations(files) == [])
    }

    @Test("positive control: every rule flags a planted token outside its allowlist")
    func sourceScanPositiveControl() {
        let planted: [String] = [
            "let b = InMemoryCredentialBackend()",
            "_ = InProcessTransport(responder: r)",
            "#if DEBUG\n#endif",
            "print(value)",
            "let log = Logger()",
            "os_log(\"x\")",
            "NSLog(\"x\")",
            "String(decoding: bytes, as: UTF8.self)",
            "UserDefaults.standard",
            "@AppStorage(\"k\") var k = 1",
            "try await store.deleteProfile(id: id, cleanupSteps: [])",
            "try await store.markCleanupStep(profileID: id, index: 0, status: .completed)",
            "try await store.removeCleanupEntry(profileID: id)",
            "try await store.recordLeaseIntent(profileID: id, operation: op)",
            "try await store.clearLeaseIntent(profileID: id, operation: op)",
            "SMAppService.mainApp",
            "import ServiceManagement",
            "let n = text.utf8.count",
            "struct Planted: Sendable, EngineAdapter {",
        ]
        #expect(planted.count == Self.rules.count)
        for (index, text) in planted.enumerated() {
            let found = Self.violations(["Views/Planted.swift": text])
            #expect(found.contains("Views/Planted.swift: \(Self.rules[index].name)"), "rule did not fire: \(Self.rules[index].name)")
        }
        #expect(Self.violations(["Credentials/SecretEntry.swift": "Array(entry.utf8)"]) == [])
        #expect(Self.violations(["Helper/LiveHelperStatusSource.swift": "import ServiceManagement\nSMAppService.mainApp"]) == [])
        #expect(Self.violations(["Views/Planted.swift": "extension Planted: EngineAdapter {}"]) == ["Views/Planted.swift: EngineAdapter conformance"])
    }

    // MARK: Sentinels (D11.6)

    @Test("after a full credential journey no view model contains a sentinel secret")
    func sentinelScan() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        let sentinels = [
            (FakeEngineAdapter.loginPassword, UIFixtures.loginSentinel, true),
            (FakeEngineAdapter.certificatePassphrase, UIFixtures.certificateSentinel, false),
            (FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, false),
        ]
        for (slot, text, remember) in sentinels {
            #expect(await h.awaitState(a.id) { $0.promptedSlots.first == slot })
            var entry = text
            guard let secret = SecretEntry.take(&entry) else {
                Issue.record("entry refused")
                return
            }
            await h.model.submitCredential(profileID: a.id, slotID: slot, secret: secret, remember: remember)?.value
        }
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.authenticated, to: attemptID)
        h.engine.send(.connected, to: attemptID)
        #expect(await h.awaitState(a.id) { $0.isConnected })
        let editor = ProfileEditor(model: h.model, mode: .edit(a.id))

        var output = ""
        dump(h.model, to: &output)
        dump(editor, to: &output)
        #expect(output.contains(UIFixtures.nameA))
        for (_, text, _) in sentinels {
            #expect(!output.contains(text))
        }
    }
}
