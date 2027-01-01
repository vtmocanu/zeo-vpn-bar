import Foundation
import OpenVPNChannel
import os
import Testing
import VPNCore
@testable import OpenVPNEngine

struct RunnerChannelTests {
    /// Counts when it is dropped. A secret is wiped at that moment.
    private struct Marked: ~Copyable, Sendable {
        let drops: OSAllocatedUnfairLock<Int>
        deinit { drops.withLock { $0 += 1 } }
    }

    @Test func aValueIsTakenOnceAndOnlyWhenItIsThere() {
        let drops = OSAllocatedUnfairLock(initialState: 0)
        let handOver = HandOver<Marked>()
        let early = handOver.take() == nil
        handOver.put(Marked(drops: drops))
        let isKept = drops.withLock { $0 } == 0
        let isTaken = handOver.take() != nil
        let isGone = handOver.take() == nil
        #expect(early && isKept && isTaken && isGone)
        #expect(drops.withLock { $0 } == 1)
    }

    /// Also when it comes only after the side that waited has gone.
    @Test(arguments: [false, true])
    func aValueThatNobodyTakesIsDropped(comesLate: Bool) async {
        let drops = OSAllocatedUnfairLock(initialState: 0)
        // From zero: one that ends below its first value stops the program.
        let mayPut = DispatchSemaphore(value: 0)
        if !comesLate { mayPut.signal() }
        func begin() {
            let handOver = HandOver<Marked>()
            Thread.detachNewThread {
                mayPut.wait()
                handOver.put(Marked(drops: drops))
            }
        }
        begin()
        if comesLate {
            #expect(drops.withLock { $0 } == 0)
            mayPut.signal()
        }
        let clock = ContinuousClock.now
        while drops.withLock({ $0 }) == 0, ContinuousClock.now - clock < .seconds(20) {
            try? await Task.sleep(for: .milliseconds(5))
        }
        #expect(drops.withLock { $0 } == 1)
    }

    @Test func theQuestionComesOutOfTheChannelOnce() async throws {
        let (channel, runner) = try #require(RunnerChannel.pair())
        let cookie = "CRV1:R:c3RhdGU=:dXNlci5h:Code"
        try OpenVPNChannel.leave(
            question: SecretBytes(copying: Array(cookie.utf8)), on: runner.fileDescriptor, until: .now + .seconds(20))
        try runner.close()
        let text = await channel.question(within: .seconds(20))?.text
        #expect(text == "Code")
        let isOver = await channel.question(within: .seconds(20)) == nil
        #expect(isOver)
    }

    /// The session hangs up when it is stopped.
    @Test func hangingUpEndsTheWaitForAQuestion() async throws {
        let (channel, runner) = try #require(RunnerChannel.pair())
        let wait = Task { await channel.question(within: .seconds(600)) == nil }
        let clock = ContinuousClock.now
        channel.hangUp()
        #expect(await wait.value)
        #expect(ContinuousClock.now - clock < .seconds(20))
        try runner.close()
    }
}
