import Foundation
import Testing

/// Brief D7, A10-2: no Swift, C or header file in any `Sources/` target or in
/// `App/` names one of the console and stdio-stream, unified-logging, or
/// process- and app-launch APIs the rules below list. Each would be a channel
/// for a credential or lease capability that no in-process sentinel test can
/// observe. Routing-socket access is confined to the helper's routing client,
/// dynamic-store writes to one store session, and network setup keys to one
/// reader that never writes. The scan matches source text, so it holds for every build
/// configuration, including ones CI never compiles; it does not see an API
/// the rules do not name. The stdio rule flags `fputs`, `fwrite` and the like
/// to any handle, not only to stdout and stderr.
///
/// PRD #3 M1: the launch rule is an allowlist keyed by rule and exact path for
/// exactly two launch sites, the helper's C launch shim and the app's auth
/// runner launcher. A match's token is the matched identifier with any call
/// parenthesis stripped, compared exactly; every other token in those files,
/// and every other rule, still applies to them. Launch identifiers are matched
/// in call and in value position (assigned or passed as a function value).
///
/// Scope: the scan catches accidental and casual launch paths, the named
/// launch APIs, and any mention of the reflective lookup primitives (symbol
/// and class lookup by name, dynamic message sends). Deliberate obfuscation a
/// text scan cannot see, such as C token pasting or names built at runtime,
/// is out of scope; the controls for a launched process are code review, the
/// runner's single-process limit, and the helper's per-identity sweep.
@Suite("Security: repository-wide source ban")
struct RepositorySourceScanTests {
    struct Rule {
        let name: String
        /// A match's token is the `tok` group when the pattern has one,
        /// otherwise the whole match without a trailing call parenthesis.
        let patterns: [String]
    }

    static let stdioRule = "console or stdio stream output"
    static let launchRule = "process or app launch"
    static let notificationRule = "user notifications"
    static let adHocRule = "debug-only verifier condition"
    static let reflectiveRule = "reflective lookup"
    static let routeRule = "routing table access"
    static let storeWriteRule = "dynamic store write"
    static let setupKeyRule = "network setup key"
    static let rejectRouteRule = "reject route request"
    static let fixtureActivationRule = "fixture DNS activation path"

    static let rules: [Rule] = [
        Rule(
            name: stdioRule,
            patterns: [#"\b(print|debugPrint|dump)\(|\bFileHandle\.standard(Error|Output)\b|\b(stderr|stdout|STDERR_FILENO|STDOUT_FILENO)\b|\b(fputs|fprintf|vfprintf|printf|vprintf|puts|putchar|fwrite|perror)\(|\bwrite\(\s*[12]\s*,|\bFileHandle\(\s*fileDescriptor:\s*[12]\b|\bv?dprintf\("#]
        ),
        Rule(
            name: "unified logging",
            patterns: [#"\b(NSLogv?|Logger|OSLog|OSSignposter)\b|\bos_(log|signpost|trace|activity)\w*|\b(syslog|vsyslog|openlog)\(|\basl_\w+\(|^\s*(@\w+\s+)*import\s+((typealias|struct|class|enum|protocol|let|var|func)\s+)?(os|OSLog)\b"#]
        ),
        Rule(
            name: launchRule,
            patterns: [
                #"\b(Process|NSTask|NSWorkspace|NSUserUnixTask|NSAppleScript|OSAScript|NSUserScriptTask|NSUserAppleScriptTask|NSUserAutomatorTask|SMJobSubmit|SMJobBless|SMLoginItemSetEnabled|wordexp)\b"#,
                // Any mention, including the type names and `let s = posix_spawnp`.
                #"\b_{0,2}posix_spawn\w*"#,
                #"\b_{0,2}f?exec(l|lp|le|v|vp|vP|vpe|ve|veat)(?=\s*\()"#,
                #"\b_{0,2}(system|popen|v?fork|rfork|forkpty)(?=\s*\()"#,
                // Excludes exactly the ServiceManagement API.
                #"(?<!SMAppService\.)\bdaemon(?=\s*\()"#,
                #"\bsyscall\s*\(\s*SYS_(execve|fork|vfork|posix_spawn)"#,
                #"\bAuthorizationExecuteWithPrivileges\b"#,
                #"\bLSOpen\w*"#,
                // Value position: the bare identifier used as a function value.
                #"(?<!\w)(?<tok>_{0,2}(f?exec(l|lp|le|v|vp|vP|vpe|ve|veat)|v?fork|rfork|forkpty|popen))\b(?!\s*\()"#,
                // `system` and `daemon` as C function values, anchored on the
                // context so the word in prose does not match.
                #"(?:[=,(:?]|\breturn)\s*&?\s*(?:[A-Za-z_]\w*\s*\.\s*)?(?<tok>system|daemon)\b(?!\s*\()"#,
            ]
        ),
        Rule(name: adHocRule, patterns: [#"\bZEOVPN_ADHOC_RUNNER\b"#]),
        // Route changes and dumps go only through the helper's routing client.
        Rule(name: routeRule, patterns: [#"\b(RTM_ADD|RTM_DELETE|RTM_CHANGE|PF_ROUTE|AF_ROUTE|NET_RT_DUMP|NET_RT_FLAGS)\b"#]),
        // Only the resolver store session writes the dynamic store (allowlist).
        Rule(name: storeWriteRule, patterns: [#"\bSCDynamicStore(SetValue|AddValue|AddTemporaryValue|RemoveValue|SetMultiple)\b"#]),
        // A reject route is requested only through the spec field (route.c
        // is the one routing writer, by the route rule), and only the guard
        // table sets it.
        Rule(name: rejectRouteRule, patterns: [#"\.(?<tok>reject)\s*=(?!=)"#, #"->(?<tok>reject)\b"#]),
        Rule(name: fixtureActivationRule, patterns: [#"(?<tok>fixture-dns)"#, #"(?<tok>activation\.json)"#]),
        // Setup keys are never written; one file reads them (allowlist).
        Rule(name: setupKeyRule, patterns: [#""(?<tok>Setup:)"#]),
        // Any mention: a looked-up symbol or class defeats every name rule above.
        Rule(
            name: reflectiveRule,
            patterns: [#"\b(dlsym|dlopen|NSClassFromString|NSSelectorFromString|NSProtocolFromString|objc_getClass|objc_lookUpClass|objc_getRequiredClass|objc_msgSend|CFBundleGetFunctionPointerForName|CFBundleGetFunctionPointersForNames)\b"#]
        ),
        // Only one file may show notifications: their text is a closed set.
        Rule(name: notificationRule, patterns: [#"\b(UN[A-Z][a-z]\w+|UserNotifications(UI)?|NSUserNotification\w*)\b"#]),
    ]

    /// Tokens a rule permits in one exact path. Additions are authorized edits
    /// of the owning milestone, one token at a time, each with a reason.
    static let allowlist: [String: [String: Set<String>]] = [
        launchRule: [
            "Sources/ZeoVPNHelperLaunch/launch.c": ["fork", "execve"],
            // posix_spawnp is never allowed: it searches PATH.
            "Sources/OpenConnectEngine/AuthRunnerLauncher.swift": [
                "posix_spawn",
                "posix_spawnattr_t",
                "posix_spawnattr_init",
                "posix_spawnattr_setflags",
                "posix_spawnattr_setsigmask",
                "posix_spawnattr_setsigdefault",
                "posix_spawnattr_destroy",
                "posix_spawn_file_actions_t",
                "posix_spawn_file_actions_addinherit_np",
                "posix_spawn_file_actions_init",
                "posix_spawn_file_actions_adddup2",
                "posix_spawn_file_actions_addopen",
                "posix_spawn_file_actions_addclose",
                "posix_spawn_file_actions_destroy",
            ],
            // The app's own executable, to check one certificate file.
            "Sources/ProfileStore/ClientIdentityCheckLauncher.swift": [
                "posix_spawn",
                "posix_spawnattr_t",
                "posix_spawnattr_init",
                "posix_spawnattr_setflags",
                "posix_spawnattr_setsigmask",
                "posix_spawnattr_setsigdefault",
                "posix_spawnattr_destroy",
                "posix_spawn_file_actions_t",
                "posix_spawn_file_actions_init",
                "posix_spawn_file_actions_adddup2",
                "posix_spawn_file_actions_addopen",
                "posix_spawn_file_actions_destroy",
            ],
            // M3 D2c-2: the fixed `/usr/sbin/scutil --dns`, for rendering evidence.
            "Sources/ZeoVPNHelper/Networking/ResolverRenderingReader.swift": [
                "posix_spawn",
                "posix_spawnattr_t",
                "posix_spawnattr_init",
                "posix_spawnattr_setflags",
                "posix_spawnattr_setsigmask",
                "posix_spawnattr_setsigdefault",
                "posix_spawnattr_destroy",
                "posix_spawn_file_actions_t",
                "posix_spawn_file_actions_init",
                "posix_spawn_file_actions_adddup2",
                "posix_spawn_file_actions_addopen",
                "posix_spawn_file_actions_destroy",
            ],
        ],
        notificationRule: [
            "Sources/ZeoVPNBar/Composition/SystemNotificationDelivery.swift": [
                "UserNotifications",
                "UNUserNotificationCenter",
                "UNUserNotificationCenterDelegate",
                "UNMutableNotificationContent",
                "UNNotificationRequest",
                "UNNotificationSound",
                "UNNotification",
                "UNNotificationResponse",
                "UNNotificationPresentationOptions",
                "UNNotificationDefaultActionIdentifier",
            ],
        ],
        adHocRule: [
            "Sources/RunnerTrust/RunnerVerifier.swift": ["ZEOVPN_ADHOC_RUNNER"],
        ],
        routeRule: [
            "Sources/ZeoVPNHelperLaunch/route.c": ["RTM_ADD", "RTM_DELETE", "RTM_CHANGE", "PF_ROUTE", "NET_RT_DUMP"],
            // PRD #53: a check asks macOS which way ordinary traffic for one
            // address goes. It only asks (RTM_GET, as any program may); the
            // bytes it sends are fixed in TunnelCheckTests.
            "Sources/LocalChecks/RouteQuestion.swift": ["PF_ROUTE"],
        ],
        // PRD #4 M3 D1: the one production store session. It adds a scoped
        // resolver as a temporary value and removes only its own key; it never
        // sets, so it cannot replace a value another session wrote.
        storeWriteRule: [
            "Sources/ZeoVPNHelper/Networking/SystemResolverStoreSession.swift": [
                "SCDynamicStoreAddTemporaryValue", "SCDynamicStoreRemoveValue",
            ],
        ],
        // The check of the tunnel's own address reads the DNS servers and
        // routers of active services, which may stand in Setup only. The
        // store-write rule still applies to this file.
        setupKeyRule: [
            "Sources/ZeoVPNHelper/Networking/NetworkServiceAddresses.swift": ["Setup:"],
        ],
        // PRD #4 M3 D1e: the loopback reject guard. The encoder honours the
        // field only for an unscoped IPv4 /31 add or delete on its own link,
        // and only the system guard table sets it.
        rejectRouteRule: [
            "Sources/ZeoVPNHelperLaunch/route.c": ["reject"],
            "Sources/ZeoVPNHelper/Networking/SystemResolverGuardTable.swift": ["reject"],
        ],
        // PRD #4 M3 D2c-1: the fixture DNS activation lives beside the lease
        // journal; only the lease store names it. The session broker's record
        // store writes it from Tests/, which this scan does not cover.
        fixtureActivationRule: [
            "Sources/ZeoVPNHelper/LeaseStore.swift": ["fixture-dns", "activation.json"],
        ],
        // PRD #8: the command-line tool must write to a terminal. Exactly its
        // entry point may name the standard streams; it handles no secret,
        // and everything it writes has passed its render layer.
        stdioRule: [
            "App/ZeoVPNCLI/main.swift": ["FileHandle.standardOutput", "FileHandle.standardError"],
        ],
    ]

    static let scannedExtensions: Set<String> = ["swift", "c", "h"]

    static var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // IntegrationTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repository root
    }

    /// Every Swift, C and header file under `Sources/` and `App/`, keyed by
    /// repository-relative path.
    static func productionFiles() throws -> [String: String] {
        let root = repositoryRoot.standardizedFileURL.path + "/"
        var files: [String: String] = [:]
        for directory in ["Sources", "App"] {
            let url = repositoryRoot.appendingPathComponent(directory, isDirectory: true)
            let walker = try #require(FileManager.default.enumerator(at: url, includingPropertiesForKeys: nil))
            for case let file as URL in walker where scannedExtensions.contains(file.pathExtension) {
                let path = String(file.standardizedFileURL.path.dropFirst(root.count))
                files[path] = try String(contentsOf: file, encoding: .utf8)
            }
        }
        return files
    }

    static func tokens(of pattern: String, in text: String) -> [String] {
        let regex = try! NSRegularExpression(pattern: pattern, options: [.anchorsMatchLines])
        let hasToken = pattern.contains("(?<tok>")
        return regex.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap { match in
            let range = hasToken ? match.range(withName: "tok") : match.range
            guard let bounds = Range(range, in: text) else { return nil }
            var token = String(text[bounds])
            if let call = token.range(of: #"\s*\($"#, options: .regularExpression) {
                token.removeSubrange(call)
            }
            return token
        }
    }

    static func violations(_ files: [String: String]) -> [String] {
        var found: [String] = []
        for rule in rules {
            for (path, text) in files.sorted(by: { $0.key < $1.key }) {
                let allowed = allowlist[rule.name]?[path] ?? []
                let offending = rule.patterns.flatMap { tokens(of: $0, in: text) }.filter { !allowed.contains($0) }
                if !offending.isEmpty {
                    found.append("\(path): \(rule.name)")
                }
            }
        }
        return found
    }

    @Test("no production source names a listed console, stdio, logging, or launch API")
    func productionSourcesNameNoListedAPI() throws {
        let files = try Self.productionFiles()
        // Positive evidence the scan read every target and both app entry points.
        let targets = Set(files.keys.compactMap { path -> String? in
            let parts = path.split(separator: "/")
            return parts.count > 2 ? parts.prefix(2).joined(separator: "/") : nil
        })
        #expect(targets.isSuperset(of: [
            "Sources/VPNCore", "Sources/PrivilegedIPC", "Sources/PrivilegedIPCCodec", "Sources/ProfileStore",
            "Sources/CredentialStore", "Sources/CredentialStoreTestSupport", "Sources/HelperClient",
            "Sources/ZeoVPNHelper", "Sources/VPNRuntime", "Sources/ZeoVPNBar",
            "Sources/EngineRunnerProtocol", "Sources/RunnerTrust", "Sources/ZeoVPNHelperLaunch",
            "Sources/COpenConnect", "Sources/OpenConnectRunner", "Sources/OpenConnectEngine",
            "App/ZeoVPNBarApp", "App/ZeoVPNHelperDaemon", "App/OpenConnectRunner",
            "Sources/AppControl", "Sources/ZeoVPNCLI", "App/ZeoVPNCLI",
        ]))
        #expect(files.keys.contains { $0.hasSuffix(".c") }, "no C source was scanned")
        #expect(files.keys.contains { $0.hasSuffix(".h") }, "no header was scanned")
        #expect(files["App/ZeoVPNHelperDaemon/main.swift"] != nil)
        #expect(files["Sources/ZeoVPNHelper/LeaseCoordinator.swift"] != nil)
        #expect(Self.violations(files) == [])
    }

    /// PRD #3 M5: the helper's launch shim exists and the launch rule finds
    /// exactly its allowlisted tokens there, so the allowlist entry is live.
    @Test("the helper launch shim exists and matches exactly its launch allowlist")
    func helperLaunchShimMatchesItsAllowlist() throws {
        let path = "Sources/ZeoVPNHelperLaunch/launch.c"
        let text = try #require(try Self.productionFiles()[path])
        let rule = try #require(Self.rules.first { $0.name == Self.launchRule })
        let found = Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) })
        #expect(found == Self.allowlist[Self.launchRule]?[path])
    }

    /// PRD #8: the tool's entry point exists and names exactly its two
    /// allowlisted streams, so the entry is live; any other stdio API there,
    /// or the same tokens in any other file, is still a violation.
    @Test("the command-line entry point matches exactly its stdio allowlist")
    func commandLineEntryMatchesItsAllowlist() throws {
        let path = "App/ZeoVPNCLI/main.swift"
        let text = try #require(try Self.productionFiles()[path])
        let rule = try #require(Self.rules.first { $0.name == Self.stdioRule })
        let found = Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) })
        #expect(found == Self.allowlist[Self.stdioRule]?[path])
        #expect(Self.violations([path: "print(value)\n"]) == ["\(path): \(Self.stdioRule)"])
        #expect(Self.violations(["Sources/ZeoVPNCLI/Render.swift": "FileHandle.standardOutput.write(d)\n"])
            == ["Sources/ZeoVPNCLI/Render.swift: \(Self.stdioRule)"])
    }

    /// PRD #4 M3 D1: the resolver store session exists and names exactly its
    /// two allowlisted writes; a set, or a write anywhere else, is a violation.
    @Test("the resolver store session matches exactly its store-write allowlist")
    func resolverStoreSessionMatchesItsAllowlist() throws {
        let path = "Sources/ZeoVPNHelper/Networking/SystemResolverStoreSession.swift"
        let text = try #require(try Self.productionFiles()[path])
        let rule = try #require(Self.rules.first { $0.name == Self.storeWriteRule })
        let found = Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) })
        #expect(found == Self.allowlist[Self.storeWriteRule]?[path])
        #expect(Self.violations([path: "SCDynamicStoreSetValue(store, key, value)\n"]) == ["\(path): \(Self.storeWriteRule)"])
        #expect(Self.violations(["Sources/ZeoVPNHelper/Networking/ResolverLifecycle.swift": "SCDynamicStoreRemoveValue(s, k)\n"])
            == ["Sources/ZeoVPNHelper/Networking/ResolverLifecycle.swift: \(Self.storeWriteRule)"])
    }

    /// Setup keys are named by the one reader only, and it writes nothing.
    @Test("the network service reader matches its setup-key allowance and cannot write")
    func networkServiceReaderMatchesItsAllowlist() throws {
        let path = "Sources/ZeoVPNHelper/Networking/NetworkServiceAddresses.swift"
        let text = try #require(try Self.productionFiles()[path])
        let rule = try #require(Self.rules.first { $0.name == Self.setupKeyRule })
        let found = Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) })
        #expect(found == Self.allowlist[Self.setupKeyRule]?[path])
        #expect(Self.violations([path: "SCDynamicStoreSetValue(store, \"Setup:/a\", value)\n"]) == ["\(path): \(Self.storeWriteRule)"])
        let other = "Sources/ZeoVPNHelper/Networking/SystemNetworkSnapshot.swift"
        #expect(Self.violations([other: "let key = \"Setup:/a\"\n"]) == ["\(other): \(Self.setupKeyRule)"])
    }

    /// PRD #4 M3 D1e: the guard table and the encoder exist and name the
    /// reject field; setting it anywhere else is a violation.
    @Test("the reject route request is set only by the guard table and read only by the encoder")
    func rejectRouteMatchesItsAllowlist() throws {
        let rule = try #require(Self.rules.first { $0.name == Self.rejectRouteRule })
        for path in ["Sources/ZeoVPNHelperLaunch/route.c", "Sources/ZeoVPNHelper/Networking/SystemResolverGuardTable.swift"] {
            let text = try #require(try Self.productionFiles()[path])
            #expect(Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) }) == ["reject"])
        }
        let elsewhere = "Sources/ZeoVPNHelper/Networking/RouteTable.swift"
        #expect(Self.violations([elsewhere: "spec.reject = 1\n"]) == ["\(elsewhere): \(Self.rejectRouteRule)"])
        #expect(Self.violations(["Sources/ZeoVPNHelperLaunch/interface.c": "if (spec->reject) {}\n"])
            == ["Sources/ZeoVPNHelperLaunch/interface.c: \(Self.rejectRouteRule)"])
        #expect(Self.violations([elsewhere: "if spec.reject == 1 {}\n"]).isEmpty)
    }

    @Test("the fixture DNS activation path is named only by the lease store")
    func fixtureActivationMatchesItsAllowlist() throws {
        let rule = try #require(Self.rules.first { $0.name == Self.fixtureActivationRule })
        let path = "Sources/ZeoVPNHelper/LeaseStore.swift"
        let text = try #require(try Self.productionFiles()[path])
        #expect(Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) }) == ["fixture-dns", "activation.json"])
        let elsewhere = "Sources/ZeoVPNHelper/LeaseCoordinator.swift"
        #expect(Self.violations([elsewhere: "let name = \"fixture-dns\"\n"]) == ["\(elsewhere): \(Self.fixtureActivationRule)"])
        #expect(Self.violations([elsewhere: "let name = \"activation.json\"\n"]) == ["\(elsewhere): \(Self.fixtureActivationRule)"])
    }

    @Test("the resolver rendering reader exists and matches exactly its launch allowlist")
    func renderingReaderMatchesItsAllowlist() throws {
        let path = "Sources/ZeoVPNHelper/Networking/ResolverRenderingReader.swift"
        let text = try #require(try Self.productionFiles()[path])
        let rule = try #require(Self.rules.first { $0.name == Self.launchRule })
        let found = Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) })
        #expect(found == Self.allowlist[Self.launchRule]?[path])
        #expect(text.contains("ResolverRenderingReader(executable: \"/usr/sbin/scutil\")"))
    }

    @Test("the auth launcher exists and positively matches its launch allowlist")
    func authLauncherMatchesItsAllowlist() throws {
        let path = "Sources/OpenConnectEngine/AuthRunnerLauncher.swift"
        let text = try #require(try Self.productionFiles()[path])
        let rule = try #require(Self.rules.first { $0.name == Self.launchRule })
        let found = Set(rule.patterns.flatMap { Self.tokens(of: $0, in: text) })
        #expect(found.contains("posix_spawn"))
        #expect(found.isSubset(of: try #require(Self.allowlist[Self.launchRule]?[path])))
    }

    /// Positive control: each planted line trips exactly the rule it names,
    /// and a lookalike identifier trips none.
    @Test("control: every rule fires on a planted token", arguments: [
        ("print(value)", "console or stdio stream output"),
        ("debugPrint(value)", "console or stdio stream output"),
        ("dump(value)", "console or stdio stream output"),
        ("NSLog(\"%@\", value)", "unified logging"),
        ("os_log(\"x\")", "unified logging"),
        ("os_signpost(.begin, log: log, name: \"x\")", "unified logging"),
        ("let log = Logger(subsystem: s, category: c)", "unified logging"),
        ("let log = OSLog(subsystem: s, category: c)", "unified logging"),
        ("import os", "unified logging"),
        ("let task = Process()", "process or app launch"),
        ("let task = NSTask()", "process or app launch"),
        ("posix_spawn(&pid, path, nil, nil, argv, envp)", "process or app launch"),
        ("execve(path, argv, envp)", "process or app launch"),
        ("execvp(path, argv)", "process or app launch"),
        ("system(command)", "process or app launch"),
        ("popen(command, \"r\")", "process or app launch"),
        ("UNUserNotificationCenter.current()", "user notifications"),
        ("import UserNotifications", "user notifications"),
        ("NSUserNotificationCenter.default.deliver(note)", "user notifications"),
        ("let note = NSUserNotification()", "user notifications"),
        ("let child = fork()", "process or app launch"),
        // A10-2: channels the first rule set missed.
        ("FileHandle.standardError.write(data)", "console or stdio stream output"),
        ("try FileHandle.standardOutput.write(contentsOf: data)", "console or stdio stream output"),
        ("fputs(text, stderr)", "console or stdio stream output"),
        ("fputs(text, handle)", "console or stdio stream output"),
        ("fprintf(handle, \"%s\", text)", "console or stdio stream output"),
        ("write(2, bytes, count)", "console or stdio stream output"),
        ("_ = write(STDERR_FILENO, bytes, count)", "console or stdio stream output"),
        ("NSLogv(format, arguments)", "unified logging"),
        ("@preconcurrency import os", "unified logging"),
        ("import os.log", "unified logging"),
        ("import OSLog", "unified logging"),
        ("import struct os.Logger", "unified logging"),
        ("os_log_with_type(log, type, \"x\")", "unified logging"),
        ("let signposter = OSSignposter()", "unified logging"),
        ("NSWorkspace.shared.open(url)", "process or app launch"),
        ("NSWorkspace.shared.openApplication(at: url, configuration: c)", "process or app launch"),
        ("LSOpenCFURLRef(url, nil)", "process or app launch"),
        // A11-1: tokens the A10-2 rules still missed.
        ("let child = vfork()", "process or app launch"),
        ("execvP(file, searchPath, argv)", "process or app launch"),
        ("fwrite(bytes, 1, count, stdout)", "console or stdio stream output"),
        ("fwrite(bytes, 1, count, handle)", "console or stdio stream output"),
        ("asl_log(client, message, level, \"%s\", text)", "unified logging"),
        ("syslog(priority, \"%s\", text)", "unified logging"),
        // A17-3.
        ("FileHandle(fileDescriptor: 2).write(data)", "console or stdio stream output"),
        ("let out = FileHandle( fileDescriptor: 1 )", "console or stdio stream output"),
        ("dprintf(2, \"%s\", text)", "console or stdio stream output"),
        ("vdprintf(2, format, arguments)", "console or stdio stream output"),
        // PRD #3 M1: launch tokens in call and value position.
        ("let child = fork ()", "process or app launch"),
        ("execve (p, a, e)", "process or app launch"),
        ("execvP(f, s, a)", "process or app launch"),
        ("__fork()", "process or app launch"),
        ("__execve(p, a, e)", "process or app launch"),
        ("__posix_spawn(&pid, p, nil, nil, a, e)", "process or app launch"),
        ("posix_spawn_file_actions_t()", "process or app launch"),
        ("fexecve(fd, a, e)", "process or app launch"),
        ("execveat(fd, p, a, e, 0)", "process or app launch"),
        ("rfork(flags)", "process or app launch"),
        ("daemon(0, 0)", "process or app launch"),
        ("Darwin.daemon(0, 0)", "process or app launch"),
        ("syscall(SYS_execve, p)", "process or app launch"),
        ("AuthorizationExecuteWithPrivileges(auth, p, 0, a, nil)", "process or app launch"),
        ("let task = NSUserUnixTask(url: url)", "process or app launch"),
        ("let script = NSAppleScript(source: s)", "process or app launch"),
        ("let f = dlsym(h, name)", "reflective lookup"),
        // A5: launch APIs and reflective primitives the earlier rules missed.
        ("wordexp(\"$(/usr/bin/true)\", &w, 0);", "process or app launch"),
        ("let s = OSAScript(source: text)", "process or app launch"),
        ("let t = try NSUserAppleScriptTask(url: url)", "process or app launch"),
        ("let t = try NSUserScriptTask(url: url)", "process or app launch"),
        ("let t = try NSUserAutomatorTask(url: url)", "process or app launch"),
        ("SMJobSubmit(domain, job, nil, &error)", "process or app launch"),
        ("void *f = dlsym(RTLD_DEFAULT, \"ex\" \"ecve\");", "reflective lookup"),
        ("void *h = dlopen(path, RTLD_NOW);", "reflective lookup"),
        ("let c = NSClassFromString(\"NST\" + \"ask\")", "reflective lookup"),
        ("let s = NSSelectorFromString(name)", "reflective lookup"),
        ("let c = objc_getClass(name)", "reflective lookup"),
        ("objc_msgSend(target, selector)", "reflective lookup"),
        // A6.
        ("pid_t c = forkpty(&m, 0, 0, 0);", "process or app launch"),
        ("let f = forkpty", "process or app launch"),
        ("SMJobBless(kSMDomainSystemLaunchd, label, auth, &error)", "process or app launch"),
        ("SMLoginItemSetEnabled(identifier, true)", "process or app launch"),
        ("let c = objc_lookUpClass(name)", "reflective lookup"),
        ("let c = objc_getRequiredClass(name)", "reflective lookup"),
        ("let p = NSProtocolFromString(name)", "reflective lookup"),
        ("let f = CFBundleGetFunctionPointerForName(bundle, name)", "reflective lookup"),
        ("CFBundleGetFunctionPointersForNames(bundle, names, pointers)", "reflective lookup"),
        ("let spawn = posix_spawnp", "process or app launch"),
        ("var fa: posix_spawn_file_actions_t? = nil", "process or app launch"),
        ("let run = execve", "process or app launch"),
        ("let f = Darwin.fork", "process or app launch"),
        ("LSOpenCFURLRef", "process or app launch"),
        ("int (*run)(const char *) = system;", "process or app launch"),
        ("int (*bg)(int, int) = daemon;", "process or app launch"),
        ("return system;", "process or app launch"),
        ("register_callback(system);", "process or app launch"),
        ("int (*run)(const char *) = &system;", "process or app launch"),
        ("#if ZEOVPN_ADHOC_RUNNER", "debug-only verifier condition"),
    ])
    func plantedTokenIsFlagged(line: String, rule: String) {
        let planted = ["Sources/Planted/Planted.swift": "import Foundation\n\(line)\n"]
        #expect(Self.violations(planted) == ["Sources/Planted/Planted.swift: \(rule)"])
    }

    @Test("control: lookalike identifiers are not flagged", arguments: [
        "let info = ProcessInfo.processInfo",
        "func reprint(_ value: Int) {}",
        "let processed = true",
        "let executor = Executor()",
        "try handle.write(contentsOf: data)",
        "try POSIXFile.write(descriptor, bytes)",
        "let written = write(descriptor, bytes, count)",
        "func rewrite(_ text: String) {}",
        "let stdoutLike = 1",
        "import OSLogLike",
        "let childForkCount = 0",
        "func runSyslogless() {}",
        "let handle = FileHandle(fileDescriptor: descriptor)",
        "let handle = FileHandle(fileDescriptor: 12)",
        "try store.executeQuery(sql)",
        "let run = executeQuery",
        "let id = processID",
        "let info = ProcessInfo.processInfo.environment",
        "let joined = forkJoin(tasks)",
        "let service = SMAppService.daemon(plistName: \"x\")",
        "// the system resolver keeps non-tunnel names",
        "/* falls back to the system trust store */",
    ])
    func lookalikeIsNotFlagged(line: String) {
        let planted = ["Sources/Planted/Planted.swift": "import Foundation\n\(line)\n"]
        #expect(Self.violations(planted) == [])
    }

    /// The two launch sites may use exactly their own tokens; any other launch
    /// token there, in call or value position, and every other rule, still
    /// fires.
    // A typed list: Swift 6.4 cannot type-check these tuples inline in the
    // @Test macro expansion in reasonable time.
    static let launchAllowlistCases: [(String, String, [String])] = [
        ("Sources/OpenConnectEngine/AuthRunnerLauncher.swift", "posix_spawnp(&pid, p, &fa, &attr, a, e)", ["process or app launch"]),
        ("Sources/OpenConnectEngine/AuthRunnerLauncher.swift", "let s = posix_spawnp", ["process or app launch"]),
        ("Sources/OpenConnectEngine/AuthRunnerLauncher.swift", "let child = fork()", ["process or app launch"]),
        ("Sources/OpenConnectEngine/AuthRunnerLauncher.swift", "print(value)", ["console or stdio stream output"]),
        ("Sources/ZeoVPNHelperLaunch/launch.c", "pid_t child = vfork();", ["process or app launch"]),
        ("Sources/ZeoVPNHelperLaunch/launch.c", "posix_spawn(&pid, p, 0, 0, a, e);", ["process or app launch"]),
        ("Sources/ZeoVPNHelperLaunch/launch.c", "write(2, message, length);", ["console or stdio stream output"]),
        ("Sources/ZeoVPNHelperLaunch/launch.c", "dup2(fd, STDERR_FILENO);", ["console or stdio stream output"]),
        ("Sources/ZeoVPNHelperLaunch/launch.c", "#if ZEOVPN_ADHOC_RUNNER", ["debug-only verifier condition"]),
        ("Sources/RunnerTrust/RunnerIdentity.swift", "#if ZEOVPN_ADHOC_RUNNER", ["debug-only verifier condition"]),
        ("Sources/OpenConnectEngine/AuthRunnerLauncher.swift", "posix_spawn(&pid, p, &fa, &attr, a, e); posix_spawn_file_actions_init(&fa); var attr: posix_spawnattr_t? = nil", []),
        ("Sources/ZeoVPNHelperLaunch/launch.c", "pid_t child = fork(); if (child == 0) { execve(path, argv, envp); }", []),
        ("Sources/RunnerTrust/RunnerVerifier.swift", "#if ZEOVPN_ADHOC_RUNNER", []),
        ("Sources/ZeoVPNHelperLaunch/route.c", "int fd = socket(PF_ROUTE, SOCK_RAW, 0);", []),
        ("Sources/ZeoVPNHelperLaunch/route.c", "h.rtm_type = RTM_GET;", []),
        ("Sources/ZeoVPNHelperLaunch/route.c", "int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, 0};", ["routing table access"]),
        ("Sources/ZeoVPNHelperLaunch/interface.c", "int fd = socket(PF_ROUTE, SOCK_RAW, 0);", ["routing table access"]),
        ("Sources/LocalChecks/RouteQuestion.swift", "let descriptor = socket(PF_ROUTE, SOCK_RAW, AF_INET)", []),
        ("Sources/LocalChecks/RouteQuestion.swift", "let kind = RTM_ADD", ["routing table access"]),
        ("Sources/LocalChecks/SystemCheckTransport.swift", "let descriptor = socket(PF_ROUTE, SOCK_RAW, AF_INET)", ["routing table access"]),
        ("Sources/ZeoVPNHelper/Engine/EngineSupervisor.swift", "let kind = RTM_ADD", ["routing table access"]),
        ("Sources/ZeoVPNHelper/Networking/Resolver.swift", "SCDynamicStoreSetValue(store, key, value)", ["dynamic store write"]),
        ("Sources/ZeoVPNHelper/Networking/Resolver.swift", "let key = \"Setup:/Network/Service\"", ["network setup key"]),
    ]

    @Test("control: the launch allowlist is exact per path and per token", arguments: launchAllowlistCases)
    func allowlistIsExact(path: String, line: String, expected: [String]) {
        let planted = [path: "\(line)\n"]
        #expect(Self.violations(planted) == expected.map { "\(path): \($0)" })
    }
}
