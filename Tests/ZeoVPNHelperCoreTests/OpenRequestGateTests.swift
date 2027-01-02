import Foundation
import Testing
@testable import ZeoVPNHelperCore

@Suite("The helper ends only between two requests")
struct OpenRequestGateTests {
    @Test("an open request keeps it from ending, and the check is not even asked")
    func openRequest() throws {
        let gate = OpenRequestGate()
        let first = try #require(gate.enter())
        let second = try #require(gate.enter())
        first.leave()
        let ended = gate.endIfIdle(mayEnd: { Issue.record("asked while a request is open"); return true }, end: { Issue.record("ended") })
        #expect(!ended)
        second.leave()
        #expect(gate.endIfIdle(mayEnd: { true }, end: {}))
    }

    @Test("leaving twice counts once")
    func leavingTwice() throws {
        let gate = OpenRequestGate()
        let first = try #require(gate.enter())
        let second = try #require(gate.enter())
        first.leave()
        first.leave()
        #expect(!gate.endIfIdle(mayEnd: { true }, end: { Issue.record("ended during a request") }))
        second.leave()
        #expect(gate.endIfIdle(mayEnd: { true }, end: {}))
    }

    @Test("a check that says no refuses nothing")
    func refusedCheck() throws {
        let gate = OpenRequestGate()
        #expect(!gate.endIfIdle(mayEnd: { false }, end: { Issue.record("ended") }))
        try #require(gate.enter()).leave()
        #expect(gate.endIfIdle(mayEnd: { true }, end: {}))
    }

    @Test("it ends once, and nothing enters afterwards")
    func endsOnce() {
        let gate = OpenRequestGate()
        var ends = 0
        #expect(gate.endIfIdle(mayEnd: { true }, end: { ends += 1 }))
        #expect(!gate.endIfIdle(mayEnd: { true }, end: { ends += 1 }))
        #expect(ends == 1)
        #expect(gate.enter() == nil)
    }

    @Test("a request that comes during the check waits for its answer", arguments: [false, true])
    func waitsForTheCheck(ends: Bool) {
        let gate = OpenRequestGate()
        let arrived = DispatchSemaphore(value: 0), entered = DispatchSemaphore(value: 0)
        let admitted = Locked<Bool?>(nil)
        let ended = gate.endIfIdle(mayEnd: {
            Thread {
                arrived.signal()
                let entry = gate.enter()
                admitted.set(entry != nil)
                entry?.leave()
                entered.signal()
            }.start()
            // The time below counts from the request, not from the start of its thread.
            #expect(arrived.wait(timeout: .now() + 10) == .success)
            // The check holds the gate, so the request cannot get past it.
            #expect(entered.wait(timeout: .now() + 0.2) == .timedOut)
            return ends
        }, end: {})
        #expect(ended == ends)
        #expect(entered.wait(timeout: .now() + 10) == .success)
        #expect(admitted.value == !ends)
    }

    @Test("many requests at once never overlap with the end")
    func manyAtOnce() {
        let gate = OpenRequestGate()
        let working = Locked(0)
        let overlaps = Locked(0)
        DispatchQueue.concurrentPerform(iterations: 2_000) { index in
            if index % 5 == 0 {
                gate.endIfIdle(mayEnd: {
                    if working.value != 0 { overlaps.update { $0 += 1 } }
                    return false
                }, end: {})
            } else if let entry = gate.enter() {
                working.update { $0 += 1 }
                working.update { $0 -= 1 }
                entry.leave()
            }
        }
        #expect(overlaps.value == 0)
        #expect(gate.endIfIdle(mayEnd: { true }, end: {}))
    }
}
