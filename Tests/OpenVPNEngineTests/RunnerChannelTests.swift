import Darwin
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

    /// The session hangs up when it is stopped. Half of a question's length is
    /// sent first: once it is gone from the channel, the reader has it and waits
    /// for the rest.
    @Test func hangingUpEndsTheWaitForAQuestion() async throws {
        let (channel, runner) = try #require(RunnerChannel.pair())
        let appEnd = try #require(Mirror(reflecting: channel).children.first { $0.label == "descriptor" }?.value as? Int32)
        let runnerEnd = runner.fileDescriptor
        try #require(send(runnerEnd, [0, 0] as [UInt8], 2, 0) == 2)
        // Three limits, so that a fault ends as a failure: the look below gives
        // up first, then the other end hangs up, then the reader's own time ends.
        let reading = Task { await channel.question(within: .seconds(90)) == nil }
        let deadline = Task {
            do { try await Task.sleep(for: .seconds(40)) } catch { return false }
            OpenVPNChannel.hangUp(runnerEnd)
            return true
        }
        var byte: UInt8 = 0
        var failure: Int32 = 0
        let lastLook = ContinuousClock.now + .seconds(20)
        while failure == 0 {
            switch recv(appEnd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) {
            case 1 where ContinuousClock.now >= lastLook: failure = ETIMEDOUT
            case 1:
                // A cancelled test also goes on to the end, so that the deadline
                // never uses the number of a channel that is closed.
                do { try await Task.sleep(for: .milliseconds(2)) } catch { failure = ECANCELED }
            case 0: failure = ECONNRESET
            default: failure = errno
            }
        }
        // Open and empty: not closed, and not still full.
        #expect(failure == EAGAIN)
        channel.hangUp()
        #expect(await reading.value)
        deadline.cancel()
        let isTooLate = await deadline.value
        #expect(!isTooLate)
        try runner.close()
    }
}
