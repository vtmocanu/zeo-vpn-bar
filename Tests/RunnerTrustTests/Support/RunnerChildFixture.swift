import Darwin
import Foundation
import RunnerTrust
import TestFolders

/// Universal (arm64 and x86_64) C children built with clang and signed ad hoc
/// with codesign, so the verifier is tested against real code signatures
/// without the app build. Each child blocks reading its standard input, so it
/// stays alive and unreaped until the test closes that pipe.
///
/// Built once per test process; tests copy the files they rename or delete.
final class RunnerChildFixture: Sendable {
    enum FixtureError: Error {
        case toolFailed(String)
        case missingHash(String)
    }

    static let shared: Result<RunnerChildFixture, any Error> = Result { try RunnerChildFixture() }

    let directory: URL
    /// Hardened runtime, no entitlements: the identity the tests pin.
    let genuine: URL
    /// Different code, same signing options.
    let impostor: URL
    /// The genuine arm64 slice combined with the impostor's x86_64 slice.
    let mixed: URL
    /// The genuine universal file plus an impostor arm64e slice, which an
    /// arm64e-capable host prefers when it runs the file.
    let extraSlice: URL
    /// The genuine source signed without the hardened runtime.
    let withoutRuntime: URL
    /// The genuine source signed with the hardened runtime and an entitlement.
    let entitled: URL

    let genuineIdentity: RunnerCodeIdentity
    let withoutRuntimeIdentity: RunnerCodeIdentity
    let entitledIdentity: RunnerCodeIdentity

    private init() throws {
        let base = TestFolders.run
            .appendingPathComponent("zeo-runner-trust-\(UUID().uuidString.lowercased())")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: false)
        guard let resolved = realpath(base.path, nil) else { throw FixtureError.toolFailed("realpath") }
        directory = URL(fileURLWithPath: String(cString: resolved))
        free(resolved)

        genuine = directory.appendingPathComponent("genuine")
        impostor = directory.appendingPathComponent("impostor")
        mixed = directory.appendingPathComponent("mixed")
        extraSlice = directory.appendingPathComponent("extra-slice")
        withoutRuntime = directory.appendingPathComponent("without-runtime")
        entitled = directory.appendingPathComponent("entitled")

        try Self.compile(tag: "genuine", to: genuine, in: directory)
        try Self.compile(tag: "impostor", to: impostor, in: directory)
        try FileManager.default.copyItem(at: genuine, to: withoutRuntime)
        try FileManager.default.copyItem(at: genuine, to: entitled)

        try Self.sign(genuine, options: ["-o", "runtime"])
        try Self.sign(impostor, options: ["-o", "runtime"])
        try Self.sign(withoutRuntime, options: [])
        let plist = directory.appendingPathComponent("entitlements.plist")
        try Data("""
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/></dict></plist>
        """.utf8).write(to: plist)
        try Self.sign(entitled, options: ["-o", "runtime", "--entitlements", plist.path])

        let genuineArm = directory.appendingPathComponent("genuine-arm64")
        let impostorIntel = directory.appendingPathComponent("impostor-x86_64")
        try Self.run("/usr/bin/xcrun", ["lipo", genuine.path, "-thin", "arm64", "-output", genuineArm.path])
        try Self.run("/usr/bin/xcrun", ["lipo", impostor.path, "-thin", "x86_64", "-output", impostorIntel.path])
        try Self.run("/usr/bin/xcrun", ["lipo", "-create", genuineArm.path, impostorIntel.path, "-output", mixed.path])
        let impostorArm64e = directory.appendingPathComponent("impostor-arm64e")
        try Self.compile(tag: "impostor", to: impostorArm64e, in: directory, architectures: ["arm64e"])
        try Self.sign(impostorArm64e, options: ["-o", "runtime"])
        try Self.run("/usr/bin/xcrun", ["lipo", "-create", genuine.path, impostorArm64e.path, "-output", extraSlice.path])

        genuineIdentity = try Self.identity(of: genuine)
        withoutRuntimeIdentity = try Self.identity(of: withoutRuntime)
        entitledIdentity = try Self.identity(of: entitled)
    }

    /// A fresh copy of `source` at a unique path in the fixture directory.
    func copy(_ source: URL) throws -> URL {
        let destination = directory.appendingPathComponent("copy-\(UUID().uuidString.lowercased())")
        try FileManager.default.copyItem(at: source, to: destination)
        return destination
    }

    // MARK: Tools

    private static func compile(
        tag: String, to output: URL, in directory: URL, architectures: [String] = ["arm64", "x86_64"]
    ) throws {
        let source = directory.appendingPathComponent("\(tag).c")
        try Data("""
        #include <unistd.h>
        static const char tag[] = "\(tag)";
        int main(void) {
            char byte;
            while (read(0, &byte, 1) > 0) {}
            return (int)sizeof(tag);
        }
        """.utf8).write(to: source)
        let arguments = architectures.flatMap { ["-arch", $0] }
        try run("/usr/bin/xcrun", ["clang"] + arguments + ["-mmacosx-version-min=14.0", "-o", output.path, source.path])
    }

    private static func sign(_ file: URL, options: [String]) throws {
        try run("/usr/bin/codesign", ["-f", "-s", "-", "-i", RunnerCodeIdentity.runnerIdentifier] + options + [file.path])
    }

    private static func identity(of file: URL) throws -> RunnerCodeIdentity {
        var hashes: [RunnerArchitecture: RunnerCodeDirectoryHash] = [:]
        for architecture in RunnerArchitecture.allCases {
            // codesign prints the display on its standard error.
            let output = try run("/usr/bin/codesign", ["-dvvv", "--arch", architecture.rawValue, file.path])
            let line = output.split(separator: "\n").first { $0.hasPrefix("CDHash=") }
            guard let line, let hash = RunnerCodeDirectoryHash(hex: String(line.dropFirst("CDHash=".count))) else {
                throw FixtureError.missingHash(architecture.rawValue)
            }
            hashes[architecture] = hash
        }
        return try RunnerCodeIdentity(teamID: nil, codeDirectoryHashes: hashes)
    }

    /// Runs a tool and returns its combined output; a nonzero exit throws.
    @discardableResult
    private static func run(_ tool: String, _ arguments: [String]) throws -> String {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: tool)
        task.arguments = arguments
        // clang leaves an empty folder there for each build for two architectures.
        task.environment = ProcessInfo.processInfo.environment.merging(["TMPDIR": TestFolders.run.path]) { $1 }
        let output = Pipe()
        task.standardOutput = output
        task.standardError = output
        try task.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        let text = String(decoding: data, as: UTF8.self)
        guard task.terminationStatus == 0 else {
            throw FixtureError.toolFailed("\(tool) \(arguments.first ?? ""): \(text)")
        }
        return text
    }
}

/// A child blocked on its standard input. It stays alive, and so unreaped,
/// until `finish()` closes that input, so its process ID cannot be reused
/// while a test verifies it.
final class RunningChild {
    private let task = Process()
    private let input = Pipe()

    init(_ executable: URL) throws {
        task.executableURL = executable
        task.standardInput = input
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        try task.run()
    }

    var processID: pid_t { task.processIdentifier }

    var isRunning: Bool { task.isRunning }

    func finish() {
        try? input.fileHandleForWriting.close()
        task.waitUntilExit()
    }
}
