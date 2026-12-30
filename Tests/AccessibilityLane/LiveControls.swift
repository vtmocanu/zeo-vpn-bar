#if DEBUG
import CoreGraphics
import Foundation

/// Self-test of the live check's own rules, without an app.
func liveCheckControls() throws {
    func expect(_ condition: Bool) throws { guard condition else { throw AXObservationFailure.unavailable } }
    func profile(_ id: String, _ state: String, cause: String? = nil, owes: Bool = false, up: Bool = false, reconnecting: Bool = false) -> LiveStatus.Profile {
        LiveStatus.Profile(id: id, name: id, state: state, failureCause: cause, cleanup: owes ? .init(scope: "leaseRelease") : nil,
                           connection: up ? .init(interface: "utun9", reconnecting: reconnecting) : nil)
    }
    func status(_ profiles: [LiveStatus.Profile]) -> LiveStatus { LiveStatus(app: .init(helper: "ready", store: "ready"), profiles: profiles) }

    // A folder for a stand-in is never taken from somebody else.
    let there = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-controls-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: there) }
    try LiveCheck.makeOwnFolder(there)
    try expect(LiveCheck.isPrivateFolder(there))
    try Data("kept".utf8).write(to: there.appendingPathComponent("file"))
    try expect((try? LiveCheck.makeOwnFolder(there)) == nil)
    try expect((try? String(contentsOf: there.appendingPathComponent("file"), encoding: .utf8)) == "kept")

    // The runner, on a clock that only moves when something waits.
    var time = ContinuousClock.now
    var signalled = false
    func clock(_ seconds: Double) -> LiveClock {
        LiveClock(runSeconds: seconds, cleanUpSeconds: 50, now: { time }, pause: { time = time.advanced(by: .seconds($0)) }, signalled: { signalled })
    }
    func run(_ steps: [LiveStep], seconds: Double = 100, clock given: LiveClock? = nil, cleanUp: LiveCleanUp = LiveCleanUp()) -> (LiveExit, [String]) {
        var lines: [String] = []
        let exit = LiveRunner.run(steps, clock: given ?? clock(seconds), cleanUp: cleanUp, secondsEach: 5) { lines.append("\($0) \($1) \($2)") }
        return (exit, lines)
    }
    var tries = 0
    let once = run([LiveStep(id: "a", seconds: 5) { tries += 1; if tries == 1 { throw LiveStop.blocked("click") } }])
    try expect(once == (.passed, ["a pass ok-second-try"]))
    tries = 0
    let always = run([LiveStep(id: "a", seconds: 5) { tries += 1; throw LiveStop.blocked("click") }, LiveStep(id: "b", seconds: 5) {}])
    try expect(always == (.checksFailed, ["a blocked click", "b pass ok"]) && tries == 2)
    tries = 0
    let failed = run([LiveStep(id: "a", seconds: 5) { tries += 1; throw LiveStop.failed("wrong") }, LiveStep(id: "b", seconds: 5) {}])
    try expect(failed == (.checksFailed, ["a fail wrong", "b pass ok"]) && tries == 1)
    try expect(run([LiveStep(id: "a", seconds: 5, required: false) { throw LiveStop.blocked("none") }]) == (.passed, ["a blocked none"]))

    // A step that does not pass is put back before the next try and the next step.
    var trace: [String] = []
    let undo = LiveCleanUp()
    tries = 0
    _ = run([LiveStep(id: "a", seconds: 5) {
        tries += 1
        let number = tries
        undo.add("undo") { trace.append("undo\(number)") }
        if number == 1 { throw LiveStop.blocked("click") }
        throw LiveStop.failed("wrong")
    }, LiveStep(id: "b", seconds: 5) { trace.append("b") }], cleanUp: undo)
    try expect(trace == ["undo1", "undo2", "b"])

    // Without a needed step no later one is tried; when it passes they all are.
    var later = 0
    let needed = run([LiveStep(id: "a", seconds: 5, needed: true) { throw LiveStop.failed("wrong") }, LiveStep(id: "b", seconds: 5) { later += 1 }], cleanUp: LiveCleanUp())
    try expect(needed == (.checksFailed, ["a fail wrong", "b blocked needed-step-not-passed"]) && later == 0)
    _ = run([LiveStep(id: "a", seconds: 5, needed: true) {}, LiveStep(id: "b", seconds: 5) { later += 1 }], cleanUp: LiveCleanUp())
    try expect(later == 1)

    // What cannot be put back stops the run before anything else is changed.
    let stuck = LiveCleanUp()
    let stopped = run([LiveStep(id: "a", seconds: 5) {
        stuck.add("undo") { throw LiveStop.failed("stuck") }
        throw LiveStop.blocked("click")
    }, LiveStep(id: "b", seconds: 5) {}], cleanUp: stuck)
    try expect(stopped == (.checksFailed, ["a blocked click", "b blocked earlier-clean-up-failed"]))

    // What depends on an earlier clean-up is left alone until that one succeeded.
    let linked = LiveCleanUp()
    var closes = false, removed = 0
    let folder = linked.add("folder") { removed += 1 }
    let dialog = linked.add("dialog") { if !closes { throw LiveStop.failed("open") } }
    folder.waits(for: dialog)
    try expect(!linked.runAll(clock: clock(100), secondsEach: 5) { _, _, _ in } && removed == 0 && linked.owed == 2)
    closes = true
    try expect(linked.runAll(clock: clock(100), secondsEach: 5) { _, _, _ in } && removed == 1)

    // An app that does not answer is asked again, and never read as "nothing there".
    let asked = clock(100)
    var reads = 0
    let answered: Int = try asked.wait(5, "late") { reads += 1; if reads < 3 { throw LiveStop.unreadable }; return reads }
    try expect(answered == 3)
    try expect(run([LiveStep(id: "a", seconds: 5) { throw LiveStop.unreadable }]) == (.checksFailed, ["a blocked app-did-not-answer"]))

    let slow = clock(100)
    let never = run([LiveStep(id: "a", seconds: 2) { let _: Int = try slow.wait(50, "late") { nil } }, LiveStep(id: "b", seconds: 5) {}], clock: slow)
    try expect(never == (.checksFailed, ["a fail step-time-limit", "b pass ok"]))
    let short = clock(3)
    let ended = run([LiveStep(id: "a", seconds: 50) { let _: Int = try short.wait(50, "late") { nil } }, LiveStep(id: "b", seconds: 5) {}], clock: short)
    try expect(ended == (.stopped, ["a blocked run-stopped", "b blocked run-stopped"]))

    // The last look has its own time, also when clean-up used all of its own.
    // It ends 6 seconds after clean-up's time, not 6 seconds after now.
    let spent = clock(10)
    func isOutOfTime() throws -> Bool { do { try spent.check(); return false } catch LiveStop.outOfTime { return true } }
    time = time.advanced(by: .seconds(62))
    spent.begin(cleanUp: 5)
    try expect(isOutOfTime())
    spent.begin(last: 6)
    try expect(!isOutOfTime())
    time = time.advanced(by: .seconds(4))
    try expect(isOutOfTime())
    spent.begin(last: 6)
    try expect(isOutOfTime())
    try expect(LiveCheck.stepSeconds + LiveCheck.cleanUpSeconds + LiveCheck.lastLookSeconds < LiveCheck.hardStopSeconds)

    // Input that is not the check's own ends the run, for good, but not clean-up.
    var idle = 1000.0
    func watched() -> LiveClock {
        LiveClock(runSeconds: 100, cleanUpSeconds: 50, now: { time }, pause: { time = time.advanced(by: .seconds($0)) }, signalled: { false }, idle: { idle })
    }
    let alone = watched()
    time = time.advanced(by: .seconds(10))
    alone.sentInput()
    idle = 0
    try alone.check()
    time = time.advanced(by: .seconds(5))
    idle = 4.9
    try alone.check()
    try expect(!alone.isUsedByOthers)
    idle = 4
    try expect(run([LiveStep(id: "a", seconds: 5) {}, LiveStep(id: "b", seconds: 5) {}], clock: alone) == (.stopped, ["a blocked run-stopped", "b blocked run-stopped"]))
    idle = 1000
    try expect(alone.isUsedByOthers && !alone.hasSpare(1) && run([LiveStep(id: "a", seconds: 5) {}], clock: alone).0 == .stopped)
    alone.begin(cleanUp: 5)
    try alone.check()
    // Also when it comes during clean-up, or after the last step.
    idle = 1000
    let late = watched()
    late.begin(cleanUp: 5)
    time = time.advanced(by: .seconds(2))
    idle = 1
    try late.check()
    idle = 1000
    try expect(late.noticeOthers())
    let last = watched()
    try expect(run([LiveStep(id: "a", seconds: 5) {}], clock: last).0 == .passed && !last.noticeOthers())
    time = time.advanced(by: .seconds(2))
    idle = 1
    try expect(last.noticeOthers())
    // Input that a person was asked for does not count; any after it does.
    idle = 1000
    let supervised = watched()
    try supervised.withPerson {
        time = time.advanced(by: .seconds(5))
        idle = 1
        try supervised.check()
    }
    try expect(!supervised.noticeOthers())
    time = time.advanced(by: .seconds(5))
    idle = 1
    try expect(supervised.noticeOthers())
    idle = 1000
    // Nor may it hide input that came before the request.
    let early = watched()
    time = time.advanced(by: .seconds(5))
    idle = 1
    var ran = false
    do { try early.withPerson { ran = true } } catch LiveStop.interrupted {}
    try expect(!ran && early.isUsedByOthers)
    idle = 1000
    try expect(LiveExit.passed.ending(clean: true, disturbed: false) == .passed && LiveExit.checksFailed.ending(clean: true, disturbed: false) == .checksFailed)
    try expect(LiveExit.passed.ending(clean: true, disturbed: true) == .stopped && LiveExit.checksFailed.ending(clean: true, disturbed: true) == .stopped)
    try expect(LiveExit.passed.ending(clean: false, disturbed: true) == .notClean && LiveExit.passed.ending(clean: false, disturbed: false) == .notClean)
    for unknown in [Double.nan, -1] {
        idle = unknown
        try expect(run([LiveStep(id: "a", seconds: 5) {}], clock: watched()).0 == .stopped)
    }

    // Clean-up: last first, each once, all of them, also after an interrupt.
    signalled = true
    let interrupted = clock(100)
    try expect(run([LiveStep(id: "a", seconds: 5) {}], clock: interrupted).0 == .stopped)
    var order: [Int] = [], lines: [String] = []
    let cleanUp = LiveCleanUp()
    cleanUp.add("one") { try interrupted.check(); order.append(1) }
    cleanUp.add("two") { order.append(2); throw LiveStop.failed("stuck") }
    try cleanUp.add("three") { order.append(3) }.run()
    let clean = cleanUp.runAll(clock: interrupted, secondsEach: 5) { id, state, _ in lines.append("\(id) \(state)") }
    try expect(!clean && order == [3, 2, 1] && lines == ["two fail"])

    // What the popover must say.
    let mixed = LiveExpectation.counts([profile("a", "connected", up: true), profile("b", "waitingForChallenge"), profile("c", "failed", cause: "x"),
                                        profile("d", "failed", cause: "userCancelled"), profile("e", "connected", up: true, reconnecting: true),
                                        profile("f", "connectedWithPersistenceWarning", up: true), profile("g", "connecting")])
    try expect(mixed == ("2 of 7 connected · 1 needs you",
                         "Zeo VPN Bar, 2 connected: a, f; 1 needs you; 1 failed; 1 connecting; 1 reconnecting"))
    // A retry that waits beside a failure or runs is neither failed nor
    // connecting, and one still listed during teardown does not count.
    let retried = LiveExpectation.counts([("a", "failed"), ("b", "connecting"), ("c", "disconnecting"), ("d", "finalizingCredentials")].map { id, state in
        var value = profile(id, state)
        if id != "d" { value.reconnect = .init(limit: 5) }
        return value
    })
    try expect(retried == ("0 of 4 connected", "Zeo VPN Bar: 0 of 4 connected, 1 connecting, 2 reconnecting"))
    let own = Bundle.main.executableURL?.lastPathComponent ?? ""
    try expect(LiveTarget.processes(named: own).contains(getpid()) && LiveTarget.processes(named: own + "-not-there").isEmpty)
    let resting = [profile("x", "disconnected"), profile("y", "failed", cause: "z"), profile("z", "disconnecting"), profile("w", "cleanupPending")]
    var retry = profile("e", "failed", cause: "z")
    retry.reconnect = .init(limit: 5)
    try expect(LiveExpectation.iconIsBare(resting) && !LiveExpectation.iconIsBare(resting + [retry]))
    for state in ["connected", "connecting", "waitingForChallenge", "waitingForKeychain"] {
        try expect(!LiveExpectation.iconIsBare(resting + [profile("a", state)]))
    }
    try expect(LiveExpectation.inOrder(["A", "B"], in: [["x A"], [], ["B"]]))
    try expect(!LiveExpectation.inOrder(["A", "B"], in: [["B"], ["A"]]) && !LiveExpectation.inOrder(["A", "B"], in: [["A B"]]))
    let screen = CGRect(x: 0, y: 0, width: 1000, height: 800), icon = CGRect(x: 900, y: 0, width: 30, height: 24)
    // An icon counts as visible only wholly in the menu bar of one screen.
    let bars = [CGRect(x: 0, y: 0, width: 1000, height: 800), CGRect(x: 1000, y: -200, width: 1000, height: 800)]
    for visible in [CGRect(x: 900, y: 3, width: 33, height: 24), CGRect(x: 1900, y: -197, width: 33, height: 24)] {
        try expect(LiveExpectation.isInMenuBar(visible, screens: bars))
    }
    for hidden in [CGRect(x: 900, y: 3, width: 40, height: 0), CGRect(x: -4000, y: 3, width: 33, height: 24),
                   CGRect(x: 980, y: 3, width: 33, height: 24), CGRect(x: 900, y: -24, width: 33, height: 24),
                   CGRect(x: 900, y: 300, width: 33, height: 24)] {
        try expect(!LiveExpectation.isInMenuBar(hidden, screens: bars))
    }
    try expect(LiveExpectation.isPlaced(CGRect(x: 620, y: 28, width: 372, height: 400), under: icon, screens: [screen]))
    for wrong in [CGRect(x: 700, y: 28, width: 372, height: 400), CGRect(x: 100, y: 28, width: 372, height: 400),
                  CGRect(x: 620, y: 28, width: 372, height: 900), CGRect(x: 620, y: 200, width: 372, height: 400)] {
        try expect(!LiveExpectation.isPlaced(wrong, under: icon, screens: [screen]))
    }

    // The end state.
    let other = profile("mine", "connected", up: true)
    let before = status([profile("a", "disconnected"), profile("b", "disconnected"), other])
    func ends(_ a: LiveStatus.Profile, _ last: LiveStatus.Profile) -> Bool {
        LiveCheck.isClean(before: before, after: status([a, profile("b", "failed", cause: "userCancelled"), last]), fixtures: ["a", "b"])
    }
    try expect(ends(profile("a", "disconnected"), other) && ends(profile("a", "failed"), other))
    try expect(!ends(profile("a", "connected", up: true), other) && !ends(profile("a", "failed", owes: true), other))
    try expect(!ends(profile("a", "disconnected"), profile("mine", "disconnected")))
    try expect(!LiveCheck.isClean(before: before, after: status([profile("a", "disconnected"), other]), fixtures: ["a", "b"]))
    // A retry that waits starts an attempt by itself, so the profile is not at rest.
    var retrying = profile("a", "failed", cause: "engineExited")
    try expect(retrying.isAtRest)
    retrying.reconnect = .init(limit: 5)
    try expect(!retrying.isAtRest)

    // Automatic reconnect must be surely off: no file or no entry is, anything unclear is not.
    let store = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-live-control-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: store, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: store) }
    func isOff(_ text: String) throws -> Bool {
        try Data(text.utf8).write(to: store.appendingPathComponent("local-preferences.json"))
        return LiveFixtureProfiles.hasNoAutomaticAction("a", store: store)
    }
    func preferences(_ value: String) -> String { #"{"schemaVersion":1,"app":{},"profiles":{"a":{"automatic":{"reconnectAutomatically":"# + value + "}}}}" }
    try expect(LiveFixtureProfiles.hasNoAutomaticAction("a", store: store))
    try expect(isOff(preferences("false")) && isOff(#"{"schemaVersion":1,"profiles":{"b":{"automatic":{"reconnectAutomatically":true}}}}"#))
    for unclear in [preferences("true"), preferences("\"no\""), #"{"schemaVersion":2}"#, "{"] { try expect(!isOff(unclear)) }

    // A fixture profile that was changed is not a fixture any more.
    func settings(host: String = LiveFixtureProfiles.host, port: String = "18443", user: String = "fixture-user", group: String? = nil) -> LiveFixtureProfiles.Settings {
        .init(id: "a", name: "a", engineProtocol: "anyConnect", gpEntry: nil, authGroup: group, username: user,
              endpoints: [.init(host: host, port: port)], serverPins: ["pin"])
    }
    let recorded = profile("a", "disconnected")
    try expect(settings().isFixture(recorded, port: 18443, pin: "pin") && !settings().isFixture(recorded, port: 18443, pin: "other"))
    for changed in [settings(host: "vpn.example.com"), settings(port: "443"), settings(user: "someone"), settings(group: "staff")] {
        try expect(!changed.isFixture(recorded, port: 18443, pin: "pin"))
    }

    // Arguments.
    let pins = ["--pin-a", "pin-sha256:a", "--pin-b", "pin-sha256:b"]
    try expect(LiveArguments(pins)?.pins == ["pin-sha256:a", "pin-sha256:b"] && LiveArguments(pins + ["--app", "/A.app"])?.app.path == "/A.app")
    try expect(LiveArguments(pins + ["--stop-gateways", "/s", "--start-gateways", "/t"])?.startGateways?.path == "/t")
    try expect(LiveArguments([]) == nil && LiveArguments(Array(pins.prefix(2))) == nil && LiveArguments(["--pin-a", "/x", "--pin-b", "/y"]) == nil)
    for wrong in [["--app"], ["--app", "A.app"], ["--app", "/A", "--app", "/B"], ["--other", "/x"], ["--stop-gateways", "/s"]] {
        try expect(LiveArguments(pins + wrong) == nil)
    }
}
#endif
