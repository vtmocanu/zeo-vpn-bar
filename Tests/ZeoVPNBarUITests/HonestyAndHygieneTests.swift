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

    @Test("incomplete OpenConnect and absent OpenVPN offer no Connect or prompt; a direct connect makes no helper call")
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
            #if ZEOVPN_OPENVPN
            // Installed, and incomplete without an import.
            let installed = true
            #else
            let installed = profile.backend == .openConnect
            #endif
            #expect(model.connectControl(for: profile) == (installed ? .unavailable(profile.backend == .openVPN ? .importIncomplete : .profileIncomplete) : .notInstalled(profile.backend)))
            #expect(model.credentialSlots[profile.id] == [])
            await model.connect(profile.id)
            #expect(model.promptedSlots(profile.id).isEmpty)
            await #expect(throws: installed ? RuntimeError.profileIncomplete : .backendNotInstalled(profile.backend)) {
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
        /// Called with the path relative to `Sources/ZeoVPNBar` and the text.
        let matches: (String, String) -> Bool
        /// Paths relative to `Sources/ZeoVPNBar` where the token is allowed.
        let allowedIn: Set<String>
    }

    private static func token(_ token: String, allowedIn: Set<String> = []) -> Rule {
        Rule(name: token, matches: { _, text in text.contains(token) }, allowedIn: allowedIn)
    }

    private static func regex(_ pattern: String) -> NSRegularExpression {
        try! NSRegularExpression(pattern: pattern)
    }

    private static func captures(_ expression: NSRegularExpression, in text: String) -> [String] {
        expression.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap { match in
            Range(match.range(at: 1), in: text).map { String(text[$0]) }
        }
    }

    private static let storedText = regex(#"(\w\.(displayName|label)\b|\bnamesSeen\b)"#)
    /// The one view line that binds a stored name without rendering it.
    private static let editorNameBinding = #"TextField("Name", text: $editor.draft.displayName)"#

    /// The label of the popover's button style, a view and no stored text. The
    /// scan knows no types, so only that file may have this line.
    private static let buttonStyleLabel = (path: "Views/PopoverSmallButtonStyle.swift", line: "configuration.label")

    /// A view line that shows a stored name or label without the sanitizer.
    private static func rendersUnsanitizedText(_ path: String, _ text: String) -> Bool {
        guard path.hasPrefix("Views/") else { return false }
        return text.split(separator: "\n").contains { line in
            let line = String(line)
            return !captures(storedText, in: line).isEmpty
                && !line.contains("DisplayText.sanitize(")
                && line.trimmingCharacters(in: .whitespaces) != editorNameBinding
                && (path, line.trimmingCharacters(in: .whitespaces)) != buttonStyleLabel
        }
    }

    private static let secureFieldBinding = regex(#"SecureField\(text:\s*\$([\w.]+)"#)

    /// A secure field bound to anything other than a view-local private state.
    private static func bindsSecureFieldOutsideState(_ path: String, _ text: String) -> Bool {
        captures(secureFieldBinding, in: text).contains { name in
            !text.contains("@State private var \(name) ")
        }
    }

    private static let engineConformance = try! NSRegularExpression(
        pattern: #"(class|struct|enum|actor|extension)\s+\w+[^{\n]*:[^{\n]*\bEngineAdapter\b"#
    )

    /// Everything that leaves the app's own windows goes through `SystemActions`.
    private static let leavesTheApp = regex(
        #"(\bNS(?:Open|Save)Panel\b|\bfile(?:Importer|Exporter|Mover)\b|\bopenURL\b|\bNSWorkspace\b|\bLink\()"#
    )

    private static let rules: [Rule] = [
        token("InMemoryCredentialBackend"),
        token("InProcessTransport"),
        token("#if DEBUG"),
        token("ZEOVPN_ADHOC_RUNNER"),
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
        token("SMAppService", allowedIn: ["Helper/LiveHelperStatusSource.swift", "Composition/SystemLoginItem.swift"]),
        token("ServiceManagement", allowedIn: ["Helper/LiveHelperStatusSource.swift", "Composition/SystemLoginItem.swift"]),
        token(".utf8", allowedIn: ["Credentials/SecretEntry.swift", "Demo/DemoComposition.swift", "Demo/DemoFolder.swift"]),
        token("withUnsafeBytes", allowedIn: ["Credentials/SecretEntry.swift", "Demo/DemoFolder.swift"]),
        token(".textContentType("),
        Rule(name: "unsanitized stored text in a view", matches: { rendersUnsanitizedText($0, $1) }, allowedIn: []),
        Rule(name: "SecureField not bound to @State", matches: { bindsSecureFieldOutsideState($0, $1) }, allowedIn: []),
        Rule(
            name: "EngineAdapter conformance",
            matches: { _, text in
                engineConformance.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
            },
            allowedIn: ["Demo/DemoEngine.swift"]
        ),
        Rule(
            name: "dialog or link outside SystemActions", matches: { !captures(leavesTheApp, in: $1).isEmpty },
            allowedIn: ["Composition/SystemActions.swift"]
        ),
    ]

    private static func violations(_ files: [String: String]) -> [String] {
        var found: [String] = []
        for (path, text) in files.sorted(by: { $0.key < $1.key }) {
            for rule in rules where !rule.allowedIn.contains(path) && rule.matches(path, text) {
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

    @Test("UI sources contain no fake, debug gate, logging, defaults, cleanup-step or lease-intent writers, or stray secret conversion")
    func sourceScan() throws {
        let files = try Self.uiSources()
        #expect(files.count > 10)
        #expect(files["Credentials/SecretEntry.swift"] != nil)
        #expect(files["Helper/LiveHelperStatusSource.swift"] != nil)
        #expect(files["Composition/SystemLoginItem.swift"] != nil)
        #expect(Self.violations(files) == [])
    }

    /// The parts that reach the user's own data, the system or a network.
    private static let liveParts = regex(
        #"(\bSystemKeychainBackend\b|\bCredentialStore\(\)|\bPrivilegedHelperClient\b|\bOpenConnectAdapter\b|\bCheckRunner\(\)|\bServerKeyLooker\b|\bAppComposition\b|\bSystemLoginItem\b|\bSystemNotificationDelivery\b|\bLiveSystemActions\b|\bLiveHelperStatusSource\b|\.production\b|\bprofileStorePaths\b)"#
    )

    @Test("the demo names no live part, and only it may conform to an engine")
    func demoSources() throws {
        let demo = try Self.uiSources().filter { $0.key.hasPrefix("Demo/") }
        #expect(demo.count >= 6)
        for (path, text) in demo { #expect(Self.captures(Self.liveParts, in: text) == [], "\(path)") }
        // Control: the live composition is made of them.
        let live = Self.captures(Self.liveParts, in: try #require(Self.uiSources()["Composition/AppComposition.swift"]))
        #expect(Set(live).isSuperset(of: ["PrivilegedHelperClient", "CheckRunner()", "ServerKeyLooker", ".production", "CredentialStore()", "SystemNotificationDelivery"]))
        #expect(Self.violations(["Demo/Planted.swift": "extension Planted: EngineAdapter {}"]) == ["Demo/Planted.swift: EngineAdapter conformance"])
    }

    @Test("positive control: every rule flags a planted token outside its allowlist")
    func sourceScanPositiveControl() {
        let planted: [String] = [
            "let b = InMemoryCredentialBackend()",
            "_ = InProcessTransport(responder: r)",
            "#if DEBUG\n#endif",
            "#if ZEOVPN_ADHOC_RUNNER\n#endif",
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
            "let copy = secret.withUnsafeBytes { Array($0) }",
            "SecureField(text: $entry).textContentType(.password)",
            "Text(verbatim: profile.displayName)",
            "SecureField(text: $model.secret) { Text(\"x\") }",
            "struct Planted: Sendable, EngineAdapter {",
            "@Environment(\\.openURL) private var openURL",
        ]
        #expect(planted.count == Self.rules.count)
        for (index, text) in planted.enumerated() {
            let found = Self.violations(["Views/Planted.swift": text])
            #expect(found.contains("Views/Planted.swift: \(Self.rules[index].name)"), "rule did not fire: \(Self.rules[index].name)")
        }
        #expect(Self.violations(["Credentials/SecretEntry.swift": "Array(entry.utf8)"]) == [])
        for text in ["NSOpenPanel()", "NSSavePanel()", ".fileImporter(isPresented: $x)", "NSWorkspace.shared.open(url)", "Link(\"x\", destination: url)"] {
            #expect(Self.violations(["Views/Planted.swift": text]).count == 1, "\(text)")
        }
        for file in ["Helper/LiveHelperStatusSource.swift", "Composition/SystemLoginItem.swift"] {
            #expect(Self.violations([file: "import ServiceManagement\nSMAppService.mainApp"]) == [])
        }
        #expect(Self.violations(["Views/Planted.swift": "extension Planted: EngineAdapter {}"]) == ["Views/Planted.swift: EngineAdapter conformance"])
        // The rendering rule also fires for labels and the name cache, and
        // spares the sanitizer, the editor binding, and non-view files.
        for line in ["Text(verbatim: slot.label)", "Text(verbatim: model.namesSeen[id] ?? \"\")"] {
            #expect(Self.violations(["Views/Planted.swift": line]) == ["Views/Planted.swift: unsanitized stored text in a view"])
        }
        #expect(Self.violations(["Views/Planted.swift": "Text(verbatim: DisplayText.sanitize(slot.label))"]) == [])
        #expect(Self.violations(["Views/Planted.swift": "    " + Self.editorNameBinding]) == [])
        let label = Self.buttonStyleLabel
        #expect(Self.violations([label.path: "    " + label.line]) == [])
        for (path, line) in [("Views/Planted.swift", label.line), (label.path, "Text(\(label.line))"), (label.path, "Text(slot.label)")] {
            #expect(Self.violations([path: line]) == ["\(path): unsanitized stored text in a view"])
        }
        #expect(Self.violations(["Model/Planted.swift": "namesSeen[profile.id] = profile.displayName"]) == [])
        #expect(Self.violations(["Views/Planted.swift": "@State private var entry = \"\"\nSecureField(text: $entry)"]) == [])
    }

    @Test("no text in the popover's sources claims a route count, applied settings or an elapsed time")
    func popoverSourceClaims() throws {
        let files = try Self.uiSources()
        let literal = Self.regex(#""([^"\n]*)""#)
        #expect(PopoverDisplayTests.overclaims(Self.captures(literal, in: #"Text("3 routes")"#).joined()))
        for path in ["Views/PopoverView.swift", "Views/MenuBarLabel.swift", "Model/ProfileStatusDisplay.swift",
                     "Model/PopoverRowDisplay.swift", "Model/MenuBarIconDisplay.swift", "Model/AppModel+Popover.swift"] {
            let texts = Self.captures(literal, in: try #require(files[path]))
            #expect(!texts.isEmpty, "\(path)")
            // The one exception says what the settings leave out, not what was applied.
            let allowed = path == "Model/AppModel+Popover.swift" ? [AppModel.noRoute] : []
            #expect(texts.filter(PopoverDisplayTests.overclaims) == allowed, "\(path)")
        }
    }

    // MARK: Failure copy (PRD #42)

    /// Claims the runtime's failure cause cannot back, each with a sentence
    /// that makes it.
    private static let bannedFailureClaims: [(pattern: String, planted: String)] = [
        // Why a server's key is different.
        (#"\b(renewed|rotated|replaced its|new (key|certificate)|key changed|changed its key)\b"#, "The server renewed its certificate."),
        (#"\b(attack\w*|intercept\w*|man.in.the.middle|impersonat\w*|not safe)\b"#, "Someone may intercept this connection."),
        // When in the attempt it happened, and what had been sent by then.
        (#"\b(before|after|during|while) (\w+ ){0,3}(password|sign-in|signing in|handshake|connecting|connected)\b"#,
         "Stopped before any password was sent."),
        (#"\b(nothing|no password|no credential)s? (was|were) sent\b"#, "Nothing was sent."),
        (#"\b(couldn't|could not) connect\b"#, "Couldn't connect"),
        (#"\bno saved pin\b|\bany (saved )?pin\b"#, "The key matches no saved pin."),
        (#"\b(certificate|key|pin) (has |is |was )?(expired|out of date)\b"#, "The server's certificate has expired."),
        // What was done with the gateway's settings, and what cleanup did.
        (#"\b(routes?|dns|names?|settings) (\w+ ){0,3}applied\b"#, "Routes and DNS were applied."),
        (#"\b(released|removed|cleaned up) (everything|all)\b"#, "The helper released everything."),
        (#"\bcleanup (is )?(finished|complete)"#, "Cleanup finished."),
        // Facts the model does not hold.
        (#"\b(first|next|backup) server\b"#, "The first server did not answer."),
        (#"\b\d+ (s|seconds|minutes|h) ago\b"#, "Last tried 20 s ago"),
    ]

    private static func failureClaims(_ text: String) -> [String] {
        bannedFailureClaims.map(\.pattern).filter {
            text.range(of: $0, options: [.regularExpression, .caseInsensitive]) != nil
        }
    }

    @Test("no failure text guesses a reason, a phase of the attempt or a finished cleanup")
    func failureCopyClaims() throws {
        for (pattern, planted) in Self.bannedFailureClaims {
            #expect(Self.failureClaims(planted).contains(pattern), "\(planted)")
        }
        for cause in PopoverDisplayTests.failures + [.userCancelled] {
            let retries: [ReconnectStatus] = [
                .waiting(number: 1, next: .now), .trying(number: 1), .stopped(.policy(.triesUsed)),
                .stopped(.policy(.hourlyLimit(.tries))), .stopped(.policy(.hourlyLimit(.signInAttempts))),
                .stopped(.policy(.causeNotEligible(cause))), .stopped(.connectUnavailable(.unavailable(.helperNotReady))), .stopped(.refused),
            ]
            for retry in retries {
                for text in StatusCardDisplayTests.texts(try StatusCardDisplayTests.card(.failed(cause), .connect, reconnect: retry)) {
                    #expect(Self.failureClaims(text) == [], "\(text)")
                }
            }
            for offersReplacement in [false, true] {
                let copy = FailureCopy(cause, offersReplacement: offersReplacement)
                let card = try StatusCardDisplayTests.card(.failed(cause), .connect, offersReplacement: offersReplacement)
                for text in [copy.title, copy.explanation, copy.nextStep ?? ""] + StatusCardDisplayTests.texts(card) {
                    #expect(Self.failureClaims(text) == [], "\(text)")
                }
            }
        }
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
            await h.model.answer(a.id, slot: slot, secret: secret, remember: remember)
        }
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.authenticated, to: attemptID)
        h.engine.send(.connected, to: attemptID)
        #expect(await h.awaitState(a.id) { $0.isConnected })
        let editor = ProfileEditor(model: h.model, mode: .edit(a.id))

        let output = Self.uiOwnedDump(h.model) + Self.uiOwnedDump(editor)
        #expect(output.contains(UIFixtures.nameA))
        let bytes = Self.decimalLines(output)
        for (_, text, _) in sentinels {
            #expect(!output.contains(text))
            #expect(!Self.containsSequence(bytes, Array(text.utf8)), "sentinel bytes found in a view model")
        }
    }

    /// Dumps a view model's own properties. The injected stores and the
    /// runtime are skipped: the Keychain double legitimately holds saved
    /// bytes there.
    private static func uiOwnedDump(_ object: AnyObject) -> String {
        let skipped: Set<String> = ["dependencies", "coordinator", "model"]
        var output = ""
        for child in Mirror(reflecting: object).children {
            let label = child.label.map { $0.hasPrefix("_") ? String($0.dropFirst()) : $0 } ?? ""
            guard !skipped.contains(label) else { continue }
            if label == "openEditors", let model = object as? AppModel {
                for editor in model.openEditors.compactMap(\.editor) { output += uiOwnedDump(editor) }
                continue
            }
            dump(child.value, to: &output, name: label)
        }
        return output
    }

    /// Every value `dump` printed as a bare decimal line, in order.
    private static func decimalLines(_ output: String) -> [UInt8] {
        output.split(separator: "\n").compactMap { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("- ") else { return nil }
            return UInt8(trimmed.dropFirst(2))
        }
    }

    private static func containsSequence(_ haystack: [UInt8], _ needle: [UInt8]) -> Bool {
        guard !needle.isEmpty, haystack.count >= needle.count else { return false }
        return (0...(haystack.count - needle.count)).contains { start in
            haystack[start..<(start + needle.count)].elementsEqual(needle)
        }
    }

    @Test("positive control: the dump scan finds a sentinel in an editor that only the model leads to")
    func sentinelScanReachesOpenEditors() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        #expect(!Self.uiOwnedDump(h.model).contains(UIFixtures.loginSentinel))
        editor.typedName = UIFixtures.loginSentinel
        #expect(Self.uiOwnedDump(h.model).contains(UIFixtures.loginSentinel))
    }

    @Test("positive control: the dump scan finds a sentinel kept as bytes")
    func sentinelScanPositiveControl() {
        final class Leaky { var kept: [UInt8] = Array(UIFixtures.loginSentinel.utf8) }
        let bytes = Self.decimalLines(Self.uiOwnedDump(Leaky()))
        #expect(Self.containsSequence(bytes, Array(UIFixtures.loginSentinel.utf8)))
    }
}
