import Foundation
import Testing
@testable import ZeoVPNHelperCore

@Suite("The helper ends itself after an update")
struct ReplacedHelperExitTests {
    /// A real file in a folder of its own, and answers that a test can change.
    private final class Scene {
        let directory: URL
        let gate = OpenRequestGate()
        let clock = Locked(ContinuousClock.now)
        let isComplete = Locked(true)
        let checks = Locked(0)
        let hasNothingToLose = Locked(true)
        let ends = Locked(0)
        private(set) var exit: ReplacedHelperExit!
        private var running: FileHandle?

        init() throws {
            directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-exit-\(UUID().uuidString.lowercased())")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let path = directory.appendingPathComponent("helper")
            try Data("old".utf8).write(to: path)
            // Keeps the old file's inode in use, as the running program does.
            running = try FileHandle(forReadingFrom: path)
            let executable = try #require(ReplacedExecutable(path: path.path, settleTime: .seconds(5)))
            exit = ReplacedHelperExit(executable: executable, gate: gate, environment: .init(
                now: { [clock] in clock.value },
                isComplete: { [checks, isComplete] in checks.update { $0 += 1 }; return isComplete.value },
                hasNothingToLose: { [hasNothingToLose] in hasNothingToLose.value },
                end: { [ends] in ends.update { $0 += 1 } }
            ))
        }
        deinit {
            try? running?.close()
            try? FileManager.default.removeItem(at: directory)
        }

        func pass(_ seconds: Int) { clock.update { $0 = $0.advanced(by: .seconds(seconds)) } }

        func replace(with text: String = "new") throws {
            let next = directory.appendingPathComponent("next")
            try Data(text.utf8).write(to: next)
            try #require(rename(next.path, directory.appendingPathComponent("helper").path) == 0)
        }

        /// Replaced, long enough ago, and not yet looked at again.
        func settled() throws {
            pass(60)
            try replace()
            #expect(exit.step() == .waitingForApp)
            pass(5)
        }
    }

    @Test("it stays while its own file is there, and checks nothing")
    func original() throws {
        let scene = try Scene()
        scene.pass(3_600)
        #expect(scene.exit.step() == .original)
        #expect(scene.checks.value == 0 && scene.ends.value == 0)
    }

    @Test("it ends once, when the new app is complete and nothing is left to do")
    func ends() throws {
        let scene = try Scene()
        try scene.settled()
        #expect(scene.exit.step() == .ended)
        #expect(scene.exit.step() == .waitingForWork)
        #expect(scene.ends.value == 1)
        #expect(scene.gate.enter() == nil)
    }

    @Test("a VPN keeps it, and the app is not checked meanwhile")
    func work() throws {
        let scene = try Scene()
        scene.hasNothingToLose.set(false)
        try scene.settled()
        for _ in 0..<3 {
            #expect(scene.exit.step() == .waitingForWork)
            scene.pass(3_600)
        }
        #expect(scene.checks.value == 0 && scene.ends.value == 0)
        // Looking alone refuses nothing.
        try #require(scene.gate.enter()).leave()
        scene.hasNothingToLose.set(true)
        #expect(scene.exit.step() == .ended)
        #expect(scene.checks.value == 1)
    }

    @Test("an app that is damaged after a check that passed keeps it")
    func damagedLater() throws {
        let scene = try Scene()
        try scene.settled()
        let request = try #require(scene.gate.enter())
        #expect(scene.exit.step() == .waitingForWork)
        #expect(scene.checks.value == 1)
        // Another file of the app: the helper's own stays as it is.
        scene.isComplete.set(false)
        request.leave()
        #expect(scene.exit.step() == .waitingForApp)
        #expect(scene.checks.value == 2 && scene.ends.value == 0)
        scene.isComplete.set(true)
        scene.pass(10)
        #expect(scene.exit.step() == .ended)
    }

    @Test("an open request keeps it")
    func openRequest() throws {
        let scene = try Scene()
        try scene.settled()
        let request = try #require(scene.gate.enter())
        #expect(scene.exit.step() == .waitingForWork)
        #expect(scene.ends.value == 0)
        request.leave()
        #expect(scene.exit.step() == .ended)
    }

    @Test("it does not end in its first twelve seconds")
    func justStarted() throws {
        let scene = try Scene()
        try scene.replace()
        #expect(scene.exit.step() == .waitingForApp)
        scene.pass(11)
        #expect(scene.exit.step() == .waitingForWork)
        #expect(scene.ends.value == 0)
        scene.pass(1)
        #expect(scene.exit.step() == .ended)
    }

    @Test("an incomplete app is checked again, less and less often")
    func incomplete() throws {
        let scene = try Scene()
        scene.isComplete.set(false)
        try scene.settled()
        #expect(scene.exit.step() == .waitingForApp)
        for (wait, checks) in [(9, 1), (1, 2), (19, 2), (1, 3), (39, 3), (1, 4)] {
            scene.pass(wait)
            #expect(scene.exit.step() == .waitingForApp)
            #expect(scene.checks.value == checks)
        }
        for _ in 0..<10 {
            scene.pass(600)
            scene.exit.step()
        }
        #expect(scene.checks.value == 14)
        #expect(scene.ends.value == 0)
        scene.isComplete.set(true)
        scene.pass(600)
        #expect(scene.exit.step() == .ended)
    }

    @Test("another file means another check")
    func replacedAgain() throws {
        let scene = try Scene()
        scene.isComplete.set(false)
        try scene.settled()
        #expect(scene.exit.step() == .waitingForApp)
        #expect(scene.checks.value == 1)
        try scene.replace(with: "newer")
        #expect(scene.exit.step() == .waitingForApp)
        scene.pass(5)
        // Before the ten seconds that the earlier file would have to wait.
        scene.isComplete.set(true)
        #expect(scene.exit.step() == .ended)
        #expect(scene.checks.value == 2)
    }

    @Test("a file that changes during the check of the app keeps it")
    func changedDuringTheCheck() throws {
        let scene = try Scene()
        let executable = try #require(ReplacedExecutable(path: scene.directory.appendingPathComponent("helper").path, settleTime: .seconds(5)))
        let gate = OpenRequestGate(), ends = Locked(0), clock = Locked(ContinuousClock.now)
        let exit = ReplacedHelperExit(executable: executable, gate: gate, environment: .init(
            now: { clock.value },
            isComplete: { [directory = scene.directory] in
                (try? FileManager.default.removeItem(at: directory.appendingPathComponent("helper"))) != nil
            },
            hasNothingToLose: { true },
            end: { ends.update { $0 += 1 } }
        ))
        clock.update { $0 = $0.advanced(by: .seconds(60)) }
        try scene.replace()
        #expect(exit.step() == .waitingForApp)
        clock.update { $0 = $0.advanced(by: .seconds(5)) }
        #expect(exit.step() == .waitingForWork)
        #expect(ends.value == 0)
        #expect(exit.step() == .waitingForApp)
        #expect(gate.enter() != nil)
    }

    @Test("a step during another one does nothing, and requests go on during the check")
    func overlapping() throws {
        let scene = try Scene()
        let executable = try #require(ReplacedExecutable(path: scene.directory.appendingPathComponent("helper").path, settleTime: .seconds(5)))
        let gate = OpenRequestGate(), clock = Locked(ContinuousClock.now)
        let inside = Locked<(() -> Void)?>(nil)
        let exit = ReplacedHelperExit(executable: executable, gate: gate, environment: .init(
            now: { clock.value }, isComplete: { inside.value?(); return true }, hasNothingToLose: { true }, end: {}
        ))
        var seen: [ReplacedHelperExit.Step] = []
        var admitted: [Bool] = []
        inside.set {
            seen.append(exit.step())
            let request = gate.enter()
            admitted.append(request != nil)
            request?.leave()
        }
        clock.update { $0 = $0.advanced(by: .seconds(60)) }
        try scene.replace()
        exit.step()
        clock.update { $0 = $0.advanced(by: .seconds(5)) }
        #expect(exit.step() == .ended)
        #expect(seen == [.waitingForApp])
        #expect(admitted == [true])
    }

    @Test("the timer alone notices the new app and ends it once", .timeLimit(.minutes(1)))
    func timer() async throws {
        let scene = try Scene()
        // More than the settle time with every look.
        scene.exit.startLooking(every: .milliseconds(10), leeway: .milliseconds(1))
        scene.exit.startLooking(every: .milliseconds(10), leeway: .milliseconds(1))
        scene.pass(60)
        try await Task.sleep(for: .milliseconds(100))
        #expect(scene.ends.value == 0 && scene.checks.value == 0)
        try scene.replace()
        #expect(await eventually(timeout: .seconds(50)) { scene.pass(6); return scene.ends.value == 1 })
        try await Task.sleep(for: .milliseconds(100))
        #expect(scene.ends.value == 1)
    }
}
