import Foundation
import Testing

/// Whether the calling thread was started by ``DedicatedThreadExecutor``.
private func onDedicatedThread() -> Bool {
    DedicatedThreadExecutor.isCurrent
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
        #expect(onDedicatedThread())
    }

    @Test(arguments: [1, 2])
    func aParameterizedCaseRunsOnTheDedicatedExecutor(_ value: Int) throws {
        #expect(Test.Case.current != nil, "the case keeps its task")
        #expect(onDedicatedThread())
    }

    @Test func anAsynchronousTestResumesOnTheDedicatedExecutor() async throws {
        try await Task.sleep(for: .milliseconds(10))
        #expect(onDedicatedThread())
    }
}
