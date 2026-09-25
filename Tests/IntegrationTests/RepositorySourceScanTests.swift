import Foundation
import Testing

/// Brief D7, A10-2: no Swift file in any `Sources/` target or in `App/` names
/// one of the console and stdio-stream, unified-logging, or process- and
/// app-launch APIs the rules below list. Each would be a channel for a
/// credential or lease capability that no in-process sentinel test can
/// observe. The scan matches source text, so it holds for every build
/// configuration, including ones CI never compiles; it does not see an API
/// the rules do not name. The stdio rule flags `fputs`, `fwrite` and the
/// like to any handle, not only to stdout and stderr.
@Suite("Security: repository-wide source ban")
struct RepositorySourceScanTests {
    struct Rule {
        let name: String
        let pattern: String
    }

    static let rules: [Rule] = [
        Rule(
            name: "console or stdio stream output",
            pattern: #"\b(print|debugPrint|dump)\(|\bFileHandle\.standard(Error|Output)\b|\b(stderr|stdout|STDERR_FILENO|STDOUT_FILENO)\b|\b(fputs|fprintf|vfprintf|printf|vprintf|puts|putchar|fwrite|perror)\(|\bwrite\(\s*[12]\s*,|\bFileHandle\(\s*fileDescriptor:\s*[12]\b|\bv?dprintf\("#
        ),
        Rule(
            name: "unified logging",
            pattern: #"\b(NSLogv?|Logger|OSLog|OSSignposter)\b|\bos_(log|signpost|trace|activity)\w*|\b(syslog|vsyslog|openlog)\(|\basl_\w+\(|^\s*(@\w+\s+)*import\s+((typealias|struct|class|enum|protocol|let|var|func)\s+)?(os|OSLog)\b"#
        ),
        Rule(
            name: "process or app launch",
            pattern: #"\b(Process|NSTask|NSWorkspace)\b|\bposix_spawn|\bexec[lv][pP]?e?\(|\b(system|popen|v?fork)\(|\bLSOpen\w*\("#
        ),
    ]

    static var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // IntegrationTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repository root
    }

    /// Every Swift file under `Sources/` and `App/`, keyed by repository-relative path.
    static func productionFiles() throws -> [String: String] {
        let root = repositoryRoot.standardizedFileURL.path + "/"
        var files: [String: String] = [:]
        for directory in ["Sources", "App"] {
            let url = repositoryRoot.appendingPathComponent(directory, isDirectory: true)
            let walker = try #require(FileManager.default.enumerator(at: url, includingPropertiesForKeys: nil))
            for case let file as URL in walker where file.pathExtension == "swift" {
                let path = String(file.standardizedFileURL.path.dropFirst(root.count))
                files[path] = try String(contentsOf: file, encoding: .utf8)
            }
        }
        return files
    }

    static func violations(_ files: [String: String]) -> [String] {
        var found: [String] = []
        for rule in rules {
            let regex = try! NSRegularExpression(pattern: rule.pattern, options: [.anchorsMatchLines])
            for (path, text) in files.sorted(by: { $0.key < $1.key }) {
                if regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil {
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
            "App/ZeoVPNBarApp", "App/ZeoVPNHelperDaemon",
        ]))
        #expect(files["App/ZeoVPNHelperDaemon/main.swift"] != nil)
        #expect(files["Sources/ZeoVPNHelper/LeaseCoordinator.swift"] != nil)
        #expect(Self.violations(files) == [])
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
    ])
    func lookalikeIsNotFlagged(line: String) {
        let planted = ["Sources/Planted/Planted.swift": "import Foundation\n\(line)\n"]
        #expect(Self.violations(planted) == [])
    }
}
