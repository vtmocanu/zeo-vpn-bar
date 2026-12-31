import Foundation
import Testing

/// Brief D1 and amendments A4 and A8: the service's unregister and the
/// lifecycle calls are reachable only through the removal files, the live-only
/// calls stay inside the live helper lane, the live seam is not public, the
/// removal actor is built once, by the composition, and only the app model
/// begins and ends the runtime's removal gate. Reads the
/// sources directly, so it holds for build configurations CI never compiles.
@Suite("Helper removal source scan")
struct HelperRemovalScanTests {
    struct Rule {
        let name: String
        let pattern: String
        /// Paths (relative to the repository root) allowed to match.
        let allowedIn: Set<String>
        /// Whether an allowed match must also sit inside `#if ZEOVPN_LIVE_XPC`.
        let liveOnly: Bool
        /// The most matches an allowed file may hold.
        var limit: Int?
        /// One whole line that one other file may hold, once, in the live lane.
        var exemptLine: (path: String, line: String)?
        /// One quoted literal that one other file may hold, once. Everything
        /// around it on the line still counts.
        var exemptLiteral: (path: String, literal: String)?
    }

    /// OpenVPN has an option of this name, which the import refuses.
    static let optionList = "Sources/OpenVPNImport/OptionReader.swift"

    /// The app's own login item. Its one call is exempt, not its file.
    static let loginItem = "Sources/ZeoVPNBar/Composition/SystemLoginItem.swift"
    static let loginItemCall = "func turnOff() async { try? await SMAppService.mainApp.unregister() }"

    static let rules: [Rule] = [
        Rule(
            name: "service accessor",
            pattern: #"\bservice\s*\(\s*\)"#,
            allowedIn: ["Sources/HelperClient/LiveXPCTransport.swift"],
            liveOnly: true
        ),
        Rule(
            name: "daemon service",
            // Whoever obtains the helper's service could unregister it under
            // another name. The one allowed line holds both words.
            pattern: #"\b(daemon|plistName)\b"#,
            allowedIn: ["Sources/HelperClient/LiveXPCTransport.swift"],
            liveOnly: true,
            limit: 2,
            exemptLiteral: (optionList, #""daemon""#)
        ),
        Rule(
            name: "unregister call",
            // No parenthesis, so a method reference is caught too.
            pattern: #"\bunregister\b"#,
            allowedIn: ["Sources/HelperClient/LiveXPCTransport.swift", "Sources/HelperClient/HelperRemoval.swift"],
            liveOnly: true,
            exemptLine: (loginItem, loginItemCall)
        ),
        Rule(
            name: "lifecycle call outside the removal actor",
            // No parenthesis, so a method reference is caught too.
            pattern: #"\b(beginUnregister|cancelUnregister)\b"#,
            // The client's own definitions, the helper's implementation, and
            // the wire operation names.
            allowedIn: [
                "Sources/HelperClient/HelperRemoval.swift",
                "Sources/HelperClient/PrivilegedHelperClient+Leases.swift",
                "Sources/ZeoVPNHelper/LeaseCoordinator.swift",
                "Sources/PrivilegedIPC/WireContract.swift",
            ],
            liveOnly: false
        ),
        Rule(
            name: "live removal factory",
            pattern: #"\bHelperRemoval\s*\.\s*live\b"#,
            allowedIn: ["Sources/ZeoVPNBar/Composition/AppComposition.swift"],
            liveOnly: true,
            limit: 1
        ),
        Rule(
            name: "runtime removal gate outside its caller",
            pattern: #"\b(beginHelperRemoval|endHelperRemoval)\b"#,
            allowedIn: ["Sources/ZeoVPNBar/Model/AppModel+Helper.swift", "Sources/VPNRuntime/RuntimeCoordinator.swift"],
            liveOnly: false
        ),
        Rule(
            name: "removal actor construction",
            pattern: #"\bHelperRemoval\s*(\(|\.\s*init\b)"#,
            allowedIn: ["Sources/HelperClient/HelperRemoval.swift"],
            liveOnly: false
        ),
        Rule(
            name: "public live service seam",
            pattern: #"\bpublic\s+(static\s+)?func\s+unregister\(|\bpublic\s+(final\s+)?(struct|class|actor)\s+LiveHelperServiceUnregistering\b"#,
            allowedIn: [],
            liveOnly: false
        ),
        Rule(
            name: "unregister error resolution",
            pattern: #"\bresolveUnregisterError\b"#,
            allowedIn: ["Sources/HelperClient/HelperUnregistration.swift", "Sources/HelperClient/LiveXPCTransport.swift"],
            liveOnly: false
        ),
    ]

    static var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // HelperClientTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repository root
    }

    static func swiftFiles() -> [(relative: String, text: String)] {
        let root = repositoryRoot.standardizedFileURL.path + "/"
        var files: [(String, String)] = []
        for directory in ["Sources", "App"] {
            let url = repositoryRoot.appendingPathComponent(directory, isDirectory: true)
            guard let walker = FileManager.default.enumerator(at: url, includingPropertiesForKeys: nil) else { continue }
            for case let file as URL in walker where file.pathExtension == "swift" {
                guard let text = try? String(contentsOf: file, encoding: .utf8) else { continue }
                files.append((String(file.standardizedFileURL.path.dropFirst(root.count)), text))
            }
        }
        return files.sorted { $0.0 < $1.0 }
    }

    /// Code lines with their live-lane flag; comment lines are skipped.
    static func codeLines(_ text: String) -> [(line: String, live: Bool)] {
        var depth = 0
        var liveDepth: Int?
        var lines: [(String, Bool)] = []
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("#if") {
                depth += 1
                if liveDepth == nil, line == "#if ZEOVPN_LIVE_XPC" { liveDepth = depth }
                continue
            }
            if line.hasPrefix("#else") || line.hasPrefix("#elseif") {
                if liveDepth == depth { liveDepth = nil }
                continue
            }
            if line.hasPrefix("#endif") {
                if liveDepth == depth { liveDepth = nil }
                depth -= 1
                continue
            }
            if line.hasPrefix("//") { continue }
            lines.append((line, liveDepth != nil))
        }
        return lines
    }

    static func violations(_ files: [(relative: String, text: String)]) -> [String] {
        var found: [String] = []
        for rule in rules {
            let regex = try! NSRegularExpression(pattern: rule.pattern)
            for file in files {
                let allowed = rule.allowedIn.contains(file.relative)
                var matches = 0
                var hit = false
                var exemptions = rule.exemptLine?.path == file.relative ? 1 : 0
                var literal = rule.exemptLiteral?.path == file.relative ? rule.exemptLiteral?.literal : nil
                for (whole, live) in codeLines(file.text) {
                    var line = whole
                    if let exempt = literal, let place = line.range(of: exempt) {
                        line.replaceSubrange(place, with: #""""#)
                        literal = nil
                    }
                    if exemptions > 0, live, line == rule.exemptLine?.line {
                        exemptions -= 1
                        continue
                    }
                    let count = regex.numberOfMatches(in: line, range: NSRange(line.startIndex..., in: line))
                    guard count > 0 else { continue }
                    matches += count
                    if !allowed || (rule.liveOnly && !live) { hit = true }
                }
                if let limit = rule.limit, matches > limit { hit = true }
                if hit { found.append("\(file.relative): \(rule.name)") }
            }
        }
        return found
    }

    @Test("the service's unregister is reachable only through the removal files, inside the live lane")
    func sourcesAreClean() {
        let files = Self.swiftFiles()
        let names = Set(files.map(\.relative))
        #expect(names.isSuperset(of: [
            "Sources/HelperClient/LiveXPCTransport.swift",
            "Sources/HelperClient/HelperRemoval.swift",
            "Sources/HelperClient/HelperUnregistration.swift",
            "Sources/ZeoVPNBar/Model/AppModel+Helper.swift",
        ]))
        #expect(files.contains { $0.relative.hasPrefix("App/") })
        #expect(Self.violations(files) == [])
    }

    @Test("the login item may unregister the app itself, on one exact line of the live lane")
    func loginItemException() throws {
        let file = try #require(Self.swiftFiles().first { $0.relative == Self.loginItem })
        #expect(Self.codeLines(file.text).filter { $0.line == Self.loginItemCall && $0.live }.count == 1)
        #expect(Self.violations([file]) == [])

        let call = "\(Self.loginItem): unregister call"
        let daemon = "\(Self.loginItem): daemon service"
        for (planted, caught) in [
            (Self.loginItemCall, [call]),
            ("try SMAppService.mainApp.unregister()", [call]),
            ("try SMAppService.daemon(plistName: name).unregister()", [daemon, call]),
            ("try service.unregister ()", [call]),
            ("let remove = SMAppService.mainApp.unregister", [call]),
            ("try HelperRegistration.unregister(after: result, health: health)", [call]),
            (Self.loginItemCall + "; other.unregister()", [call]),
        ] {
            let text = file.text.replacingOccurrences(of: Self.loginItemCall, with: Self.loginItemCall + "\n" + planted)
            #expect(Self.violations([(Self.loginItem, text)]) == caught, "\(planted)")
        }
        #expect(Self.violations([(Self.loginItem, Self.loginItemCall)]) == [call], "outside the live lane")
        let other = "Sources/ZeoVPNBar/Model/Planted.swift"
        #expect(Self.violations([(other, "#if ZEOVPN_LIVE_XPC\n\(Self.loginItemCall)\n#endif")]) == ["\(other): unregister call"])
    }

    @Test("control: the login item's exact line cannot be given another meaning by a type of the same name")
    func controlShadowedService() throws {
        let file = try #require(Self.swiftFiles().first { $0.relative == Self.loginItem })
        let shadow = """
        private enum SMAppService {
            static var mainApp: ServiceManagement.SMAppService {
                ServiceManagement.SMAppService.daemon(plistName: "helper.plist")
            }
        }
        """
        let text = file.text.replacingOccurrences(of: "import ServiceManagement\n", with: "import ServiceManagement\n" + shadow + "\n")
        #expect(text != file.text && text.contains(Self.loginItemCall))
        #expect(Self.violations([(Self.loginItem, text)]) == ["\(Self.loginItem): daemon service"])
    }

    @Test("control: the helper's service is obtained once, in the transport, inside the live lane")
    func controlDaemonService() {
        let transport = "Sources/HelperClient/LiveXPCTransport.swift"
        let line = "SMAppService.daemon(plistName: name)"
        #expect(Self.violations([(transport, "#if ZEOVPN_LIVE_XPC\n\(line)\n#endif")]).isEmpty)
        #expect(Self.violations([(transport, "#if ZEOVPN_LIVE_XPC\n\(line)\n\(line)\n#endif")]) == ["\(transport): daemon service"])
        #expect(Self.violations([(transport, line)]) == ["\(transport): daemon service"])
    }

    @Test("the list of refused OpenVPN options may name daemon once, as a quoted literal and nothing else")
    func optionListException() throws {
        let file = try #require(Self.swiftFiles().first { $0.relative == Self.optionList })
        #expect(file.text.components(separatedBy: #""daemon""#).count == 2)
        #expect(Self.violations([file]) == [])
        let caught = ["\(Self.optionList): daemon service"]
        let call = "SMAppService.daemon(plistName: name)"
        for planted in [#"let more = "daemon""#, call, "let plistName = 1", "let use = SMAppService.daemon"] {
            #expect(Self.violations([(Self.optionList, file.text + "\n" + planted)]) == caught, "\(planted)")
            #expect(Self.violations([(Self.optionList, planted + "\n" + file.text)]) == caught, "\(planted) before it")
        }
        for (line, isAllowed) in [
            (#"["cd", "daemon", "log"]"#, true), (#"["daemon", "daemon"]"#, false), (#"["daemon"]; \#(call)"#, false),
            (#"\#(call); ["daemon"]"#, false), (#"["daemon", plistName]"#, false), (#"[" daemon "]"#, false),
        ] {
            #expect(Self.violations([(Self.optionList, line)]) == (isAllowed ? [] : caught), "\(line)")
        }
        let other = "Sources/OpenVPNImport/OptionNames.swift"
        #expect(Self.violations([(other, #"["daemon"]"#)]) == ["\(other): daemon service"])
    }

    @Test("control: each rule fires on a planted call outside the removal files", arguments: [
        "let s = HelperRegistration.service()",
        "try service.unregister()",
        "try HelperUnregistration.resolveUnregisterError(error, statusAfterwards: status)",
        "let r = try await client.beginUnregister(operationID: OperationID())",
        "_ = try await client.cancelUnregister(operationID: OperationID())",
        // Evasions: a method reference, and a space before the parenthesis.
        "let resume = client.cancelUnregister",
        "let r = try await client.beginUnregister (operationID: OperationID())",
        "try service.unregister ()",
        "let remove = service.unregister",
        "let helper = SMAppService.daemon",
        "let s = HelperRegistration.service( )",
        "let removal = HelperRemoval(lifecycle: fake, service: seam)",
        "let removal = HelperRemoval.init(lifecycle: fake, service: seam)",
        "let removal = HelperRemoval .live(client: client)",
        "let removal = HelperRemoval . live(client: client)",
        "_ = await c.beginHelperRemoval()",
        "await c.endHelperRemoval(token)",
        "let begin = coordinator.beginHelperRemoval",
    ])
    func controlRulesFire(planted: String) {
        #expect(Self.violations([("Sources/ZeoVPNBar/Model/Planted.swift", "struct Planted {}\n" + planted)]).count == 1)
    }

    @Test("control: a view that begins the runtime removal gate is caught")
    func controlGateInView() {
        let view = "Sources/ZeoVPNBar/Views/ProfileDetailView.swift"
        #expect(Self.violations([(view, "struct V {}\n_ = await c.beginHelperRemoval()")]) == ["\(view): runtime removal gate outside its caller"])
    }

    @Test("control: the live factory is allowed once, in the composition, inside the live lane")
    func controlLiveFactory() {
        let composition = "Sources/ZeoVPNBar/Composition/AppComposition.swift"
        let once = "#if ZEOVPN_LIVE_XPC\nreturn HelperRemoval.live(client: client)\n#endif"
        #expect(Self.violations([(composition, once)]).isEmpty)
        let twice = "#if ZEOVPN_LIVE_XPC\nlet a = HelperRemoval.live(client: client)\nlet b = HelperRemoval.live(client: other)\n#endif"
        #expect(Self.violations([(composition, twice)]) == ["\(composition): live removal factory"])
        #expect(Self.violations([(composition, "return HelperRemoval.live(client: client)")]) == ["\(composition): live removal factory"])
    }

    @Test("control: a public live seam fires even in the removal files")
    func controlPublicSeam() {
        let transport = "Sources/HelperClient/LiveXPCTransport.swift"
        let removal = "Sources/HelperClient/HelperRemoval.swift"
        let publicUnregister = "#if ZEOVPN_LIVE_XPC\npublic static func unregister(after result: BeginUnregisterResult, health: HealthResult) throws {\n#endif"
        #expect(Self.violations([(transport, publicUnregister)]) == ["\(transport): public live service seam"])
        #expect(Self.violations([(transport, "#if ZEOVPN_LIVE_XPC\nstatic func unregister(after result: BeginUnregisterResult, health: HealthResult) throws {\n#endif")]).isEmpty)
        #expect(Self.violations([(removal, "#if ZEOVPN_LIVE_XPC\npublic struct LiveHelperServiceUnregistering: HelperServiceUnregistering {\n#endif")]) == ["\(removal): public live service seam"])
        #expect(Self.violations([(removal, "#if ZEOVPN_LIVE_XPC\nstruct LiveHelperServiceUnregistering: HelperServiceUnregistering {\n#endif")]).isEmpty)
    }

    @Test("control: an allowed file still fires outside the live lane, and a comment never does")
    func controlLiveOnly() {
        let removal = "Sources/HelperClient/HelperRemoval.swift"
        #expect(Self.violations([(removal, "#if ZEOVPN_LIVE_XPC\ntry HelperRegistration.unregister(after: r, health: h)\n#endif")]).isEmpty)
        #expect(Self.violations([(removal, "try HelperRegistration.unregister(after: r, health: h)")]) == ["\(removal): unregister call"])
        #expect(Self.violations([(removal, "#if ZEOVPN_LIVE_XPC\n#else\ntry service.unregister()\n#endif")]) == ["\(removal): unregister call"])
        #expect(Self.violations([("Sources/ZeoVPNBar/Model/Planted.swift", "/// calls `unregister(after:health:)`")]).isEmpty)
    }
}
