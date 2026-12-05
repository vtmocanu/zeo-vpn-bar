import Foundation
import Testing

/// Whether the calling thread was started by ``DedicatedThreadExecutor``.
private func onDedicatedThread() -> Bool {
    guard #available(macOS 15.0, *) else { return false }
    return DedicatedThreadExecutor.isCurrent
}

@Suite("Test scheduling: a test without the trait does not run on the dedicated executor")
struct CooperativePoolBaselineTests {
    @Test func aSynchronousTestRunsElsewhere() {
        #expect(!onDedicatedThread())
    }
}

@Suite("Test scheduling: the off-pool trait", .offCooperativePool)
struct OffCooperativePoolTests {
    @Test func aSynchronousTestRunsOnTheDedicatedExecutor() throws {
        guard #available(macOS 15.0, *) else { return }
        #expect(onDedicatedThread())
    }

    @Test(arguments: [1, 2])
    func aParameterizedCaseRunsOnTheDedicatedExecutor(_ value: Int) throws {
        guard #available(macOS 15.0, *) else { return }
        #expect(Test.Case.current != nil, "the case keeps its task")
        #expect(onDedicatedThread())
    }

    @Test func anAsynchronousTestResumesOnTheDedicatedExecutor() async throws {
        guard #available(macOS 15.0, *) else { return }
        try await Task.sleep(for: .milliseconds(10))
        #expect(onDedicatedThread())
    }
}
