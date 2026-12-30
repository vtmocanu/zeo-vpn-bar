import Foundation
import Testing

/// `task test:tsan` runs the suite that forks on its own. Under the Thread
/// Sanitizer a fork can deadlock against another thread that holds an at-fork
/// lock, and the gate then hangs without a report.
struct SanitizerRecipeTests {
    @Test("the sanitizer recipe runs the forking suite serially, then its exact complement, as two instrumented phases")
    func forkingSuiteRunsAlone() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let taskfile = try String(contentsOf: root.appendingPathComponent("Taskfile.yml"), encoding: .utf8)
        let start = try #require(taskfile.range(of: "  test:tsan:\n"))
        let end = try #require(taskfile.range(of: "  test:engine-driver:\n", range: start.upperBound..<taskfile.endIndex))
        let recipe = String(taskfile[start.lowerBound..<end.lowerBound])
        let lines = recipe.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }
        #expect(lines.filter { $0.hasPrefix("- ") } == [
            "- task: test:engine-driver",
            "- swift test --sanitize=thread --no-parallel --filter {{.TSAN_FORK_SELECTOR | shellQuote}}",
            "- swift test --skip-build --sanitize=thread --skip {{.TSAN_FORK_SELECTOR | shellQuote}}",
        ])
        let selector = "^ZeoVPNHelperCoreTests[.]LaunchShimTests/"
        #expect(lines.filter { $0.hasPrefix("TSAN_FORK_SELECTOR:") } == ["TSAN_FORK_SELECTOR: '\(selector)'"])
        #expect(!recipe.contains("ignore_error") && !recipe.contains("deps:") && !recipe.contains("TSAN_OPTIONS"))
        let regex = try NSRegularExpression(pattern: selector)
        for (id, selected) in [
            ("ZeoVPNHelperCoreTests.LaunchShimTests/anUnprivilegedSweeperEndsWithTheGroupsStatus()", true),
            ("ZeoVPNHelperCoreTests.OtherLaunchShimTests/notTheSuite()", false),
            ("OtherTests.LaunchShimTests/notTheModule()", false),
            ("IntegrationTests.SanitizerRecipeTests/forkingSuiteRunsAlone()", false),
        ] {
            #expect((regex.firstMatch(in: id, range: NSRange(id.startIndex..., in: id)) != nil) == selected, "\(id)")
        }
    }
}
