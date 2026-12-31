import Foundation
import Testing

/// The built `zeovpn` executable, found beside the test bundle in the build
/// products directory. Nil when it was not built with the tests.
private let zeovpnURL: URL? = {
    var starts = Bundle.allBundles.map(\.bundleURL)
    starts.append(URL(fileURLWithPath: CommandLine.arguments[0]))
    if let index = CommandLine.arguments.firstIndex(of: "--test-bundle-path"), index + 1 < CommandLine.arguments.count {
        starts.append(URL(fileURLWithPath: CommandLine.arguments[index + 1]))
    }
    for start in starts where start.path.contains(".xctest") {
        var directory = start
        while directory.pathExtension != "xctest", directory.path != "/" { directory.deleteLastPathComponent() }
        let candidate = directory.deletingLastPathComponent().appendingPathComponent("zeovpn")
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
    }
    return nil
}()

private func runTool(_ arguments: [String]) throws -> (status: Int32, out: String, err: String) {
    let process = Process()
    process.executableURL = try #require(zeovpnURL)
    process.arguments = arguments
    let out = Pipe(), err = Pipe()
    process.standardOutput = out
    process.standardError = err
    try process.run()
    let outData = out.fileHandleForReading.readDataToEndOfFile()
    let errData = err.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (process.terminationStatus, String(decoding: outData, as: UTF8.self), String(decoding: errData, as: UTF8.self))
}

/// Only paths that never reach the endpoint: the tool resolves the real
/// per-user endpoint, and whether an app is serving it is not this test's to
/// decide.
@Suite(
    "zeovpn executable: usage paths",
    .timeLimit(.minutes(1)),
    .enabled(if: zeovpnURL != nil, "zeovpn is not built beside the test bundle; run Scripts/native-swift/swift build --product zeovpn")
)
struct CLIProcessTests {
    @Test("an unknown command exits 64 with the usage on stderr and nothing on stdout")
    func unknownCommand() throws {
        let result = try runTool(["bogus"])
        #expect(result.status == 64)
        #expect(result.out.isEmpty)
        #expect(result.err.hasPrefix("zeovpn: unknown command: bogus\n"))
        #expect(result.err.contains("usage: zeovpn status [--json]"))
    }

    @Test("help exits 0 with the usage on stdout and nothing on stderr")
    func help() throws {
        let result = try runTool(["help"])
        #expect(result.status == 0)
        #expect(result.err.isEmpty)
        #expect(result.out.hasPrefix("usage: zeovpn status [--json]"))
    }
}
