import Darwin
import Foundation
import LiveFixtureGateway
import Testing

/// A stand-in for the app behind `zeovpn`, the fixture and the person. Every
/// call is recorded; time moves only when the setup pauses.
private final class StubTools: LiveSetupTools {
    struct Profile {
        var name: String
        var engineProtocol = "anyConnect"
        var username = "fixture-user"
        var host = LiveSetup.loopbackHost()
        var port: String
        var pin: String
        var challenge: Bool
        var saved = false
        var state = "disconnected"
        var failureCause: String?
        var cleanupOwed = false
    }

    /// How the app ends an attempt that never connected when it is
    /// cancelled. The app ends it failed with `userCancelled`, and the
    /// disconnect reports that failure (exit 2).
    enum CancelEnding {
        case userCancelled
        /// Ends disconnected and the disconnect exits 0.
        case disconnected
        /// Ends failed with another cause, exit 2.
        case failed(String)
        /// Exits 2 while the attempt is still tearing down.
        case notSettled
        /// Ends failed with `userCancelled`, exit 2, but cleanup is owed.
        case cleanupOwed
    }

    enum Person {
        /// Types the password with Remember on (and the code for B).
        case types
        /// Types the password with Remember off.
        case forgetsRemember
        /// Never types anything.
        case away
    }

    static let pins = ["A": "pin-sha256:" + String(repeating: "A", count: 43) + "=",
                       "B": "pin-sha256:" + String(repeating: "B", count: 43) + "="]

    var profiles: [(id: String, profile: Profile)] = []
    var calls: [[String]] = []
    var told: [String] = []
    var fixtureStarts = 0
    var fixtureStops = 0
    var person = Person.types
    var clock: Int64 = 0
    // Faults.
    /// Calls whose first argument is here end as this (a timeout or an
    /// unreapable child).
    var callEnding: [String: LiveToolResult.Ending] = [:]
    var disconnectFails = false
    var cancelEnding = CancelEnding.userCancelled
    /// The disconnect answers success while the attempt stays active.
    var disconnectLeavesActive = false
    /// Setup's connect asks for input, then the tool loses its stream and
    /// exits while the app's attempt keeps waiting.
    var connectLosesStream = false
    /// The connect ignores a disconnect and keeps running; `stop` reaps it
    /// unless `connectUnreapable`.
    var connectIgnoresCancel = false
    var connectUnreapable = false
    /// Another attempt starts on the profile just before setup's connect,
    /// which the app therefore refuses.
    var foreignAttemptBeforeConnect = false
    /// The profile shows a challenge while setup's connect never reports an
    /// input request (an attempt setup cannot prove is its own).
    var unprovenChallengeFor: String?
    var fixtureStart = LiveFixtureStart.ready(StubTools.pins)
    var fixtureStopReaps = true
    private(set) var connectsStarted: [StubConnect] = []
    private var nextID = 1
    private var running: [String: StubConnect] = [:]

    func add(_ name: String, slot: String, saved: Bool = false, change: (inout Profile) -> Void = { _ in }) -> String {
        var profile = Profile(name: name, port: slot == "A" ? "18443" : "18444", pin: Self.pins[slot]!,
                              challenge: slot == "B", saved: saved)
        change(&profile)
        let id = "id-\(nextID)"
        nextID += 1
        profiles.append((id, profile))
        return id
    }

    func index(_ id: String) -> Int? { profiles.firstIndex { $0.id == id } }
    var adds: Int { calls.filter { $0.starts(with: ["profile", "add"]) }.count }
    var connects: [[String]] { calls.filter { $0.first == "connect" } }
    var disconnects: [[String]] { calls.filter { $0.first == "disconnect" } }

    func zeovpn(_ arguments: [String], milliseconds: Int64) -> LiveToolResult {
        calls.append(arguments)
        if let first = arguments.first, let ending = callEnding[first] { return LiveToolResult(ending) }
        switch Array(arguments.prefix(2)) {
        case ["status", "--json"]:
            let list = profiles.map { entry -> String in
                let p = entry.profile
                var fields = "\"id\":\"\(entry.id)\",\"name\":\"\(p.name)\",\"state\":\"\(p.state)\",\"backend\":\"openConnect\",\"stateText\":\"x\""
                if let cause = p.failureCause { fields += ",\"failureCause\":\"\(cause)\"" }
                if p.cleanupOwed { fields += ",\"cleanup\":{\"scope\":\"leaseRelease\",\"retryable\":true,\"failures\":[\"x\"]}" }
                return "{" + fields + "}"
            }
            return LiveToolResult(exit: 0, output: "{\"app\":{\"store\":\"ready\",\"helperText\":\"h\"},\"profiles\":[" + list.joined(separator: ",") + "]}")
        case ["profile", "show"]:
            guard let id = arguments.last, let index = index(id) else { return LiveToolResult(exit: 65, output: "") }
            let p = profiles[index].profile
            return LiveToolResult(exit: 0, output: "{\"id\":\"\(id)\",\"name\":\"\(p.name)\",\"engineProtocol\":\"\(p.engineProtocol)\",\"username\":\"\(p.username)\",\"endpoints\":[{\"host\":\"\(p.host)\",\"port\":\"\(p.port)\"}],\"serverPins\":[\"\(p.pin)\"]}")
        case ["profile", "add"]:
            let name = arguments.last!
            let endpoint = arguments[arguments.firstIndex(of: "--endpoint")! + 1]
            let pin = arguments[arguments.firstIndex(of: "--pin")! + 1]
            let port = String(endpoint.split(separator: ":").last!)
            let id = add(name, slot: port == "18443" ? "A" : "B") { $0.pin = pin }
            return LiveToolResult(exit: 0, output: "{\"id\":\"\(id)\",\"name\":\"\(name)\",\"nameShared\":false}")
        case ["disconnect", "--json"]:
            guard let id = arguments.last, let index = index(id) else { return LiveToolResult(exit: 65, output: "") }
            if disconnectFails { return LiveToolResult(exit: 2, output: "") }
            if disconnectLeavesActive {
                running.removeValue(forKey: id)?.status = 2
                return LiveToolResult(exit: 0, output: "{}")
            }
            switch profiles[index].profile.state {
            case "disconnected": return LiveToolResult(exit: 0, output: "{}")
            case "failed": return LiveToolResult(exit: 2, output: "{}")
            case "connected":
                profiles[index].profile.state = "disconnected"
                return LiveToolResult(exit: 0, output: "{}")
            default: break
            }
            // An attempt that never connected: the app ends it as cancelled.
            var exit: Int32 = 2
            var ends = true
            switch cancelEnding {
            case .userCancelled:
                profiles[index].profile.state = "failed"
                profiles[index].profile.failureCause = "userCancelled"
            case .disconnected:
                profiles[index].profile.state = "disconnected"
                exit = 0
            case .failed(let cause):
                profiles[index].profile.state = "failed"
                profiles[index].profile.failureCause = cause
            case .notSettled:
                profiles[index].profile.state = "disconnecting"
                ends = false
            case .cleanupOwed:
                profiles[index].profile.state = "failed"
                profiles[index].profile.failureCause = "userCancelled"
                profiles[index].profile.cleanupOwed = true
            }
            if ends, let connect = running.removeValue(forKey: id), !connectIgnoresCancel {
                connect.status = connect.status ?? exit
            }
            return LiveToolResult(exit: exit, output: "{}")
        default:
            return LiveToolResult(exit: 64, output: "")
        }
    }

    func startZeovpn(_ arguments: [String]) -> any LiveBackgroundTool {
        calls.append(arguments)
        let connect = StubConnect(reapable: !connectUnreapable)
        connectsStarted.append(connect)
        guard arguments.first == "connect", let id = arguments.last, let index = index(id) else {
            connect.status = 65
            return connect
        }
        if foreignAttemptBeforeConnect {
            profiles[index].profile.state = "waitingForChallenge"
            connect.status = 5
            return connect
        }
        running[id] = connect
        if unprovenChallengeFor == id {
            profiles[index].profile.state = "waitingForChallenge"
            return connect
        }
        progress(index)
        if connectLosesStream {
            running.removeValue(forKey: id)?.status = 76
        }
        return connect
    }

    /// Where setup's attempt goes next, given what is saved; an input
    /// request prints the tool's notice on the connect's error stream.
    private func progress(_ index: Int) {
        let profile = profiles[index].profile
        if !profile.saved {
            ask(index, "waitingForCredentials")
        } else if profile.challenge {
            ask(index, "waitingForChallenge")
        } else {
            connected(index)
        }
    }

    private func ask(_ index: Int, _ state: String) {
        profiles[index].profile.state = state
        profiles[index].profile.failureCause = nil
        running[profiles[index].id]?.lines.append(
            "zeovpn: \(profiles[index].profile.name) needs input in the app: open Zeo VPN Bar and select \(profiles[index].profile.name)."
        )
    }

    private func connected(_ index: Int) {
        profiles[index].profile.state = "connected"
        profiles[index].profile.failureCause = nil
        running.removeValue(forKey: profiles[index].id)?.status = 0
    }

    func startFixture(stateDirectory: String) -> LiveFixtureStart {
        fixtureStarts += 1
        return fixtureStart
    }

    func stopFixture() -> Bool {
        fixtureStops += 1
        return fixtureStopReaps
    }

    func tell(_ text: String) {
        told.append(text)
        guard text.contains("type the password"), person != .away,
              let index = profiles.firstIndex(where: { text.contains("\"" + $0.profile.name + "\"") }) else { return }
        // The person answers the waiting attempt in the app.
        if person == .types { profiles[index].profile.saved = true }
        if profiles[index].profile.challenge {
            ask(index, "waitingForChallenge")
        }
        connected(index)
    }

    func pause(milliseconds: Int64) { clock += milliseconds }
    func now() -> Int64 { clock }
}

private final class StubConnect: LiveBackgroundTool {
    var status: Int32?
    var lines: [String] = []
    var stops = 0
    let reapable: Bool
    init(reapable: Bool) { self.reapable = reapable }
    func exitStatus() -> Int32? { status }
    func errorLines() -> [String] { lines }
    func stop() -> Bool {
        stops += 1
        if reapable, status == nil { status = 143 }
        return reapable
    }
}

/// How the app shows a cancelled attempt that never connected.
private func endedCancelled(_ profile: StubTools.Profile) -> Bool {
    profile.state == "failed" && profile.failureCause == "userCancelled" && !profile.cleanupOwed
}

private func limits() -> LiveSetupLimits {
    var limits = LiveSetupLimits()
    limits.checkMilliseconds = 5_000
    limits.promptMilliseconds = 20_000
    limits.pollMilliseconds = 100
    limits.cleanupMilliseconds = 1_000
    return limits
}

private func state(_ directory: TemporaryStateDirectory) -> [String: String]? {
    guard let data = FileManager.default.contents(atPath: directory.path + "/setup-state.json") else { return nil }
    return try? JSONSerialization.jsonObject(with: data) as? [String: String]
}

private func writeState(_ directory: TemporaryStateDirectory, _ text: String, mode: mode_t = 0o600) throws {
    let path = directory.path + "/setup-state.json"
    try Data(text.utf8).write(to: URL(fileURLWithPath: path))
    try #require(chmod(path, mode) == 0)
}

/// Threads spawning `/usr/bin/true` until stopped, so a lock taken meanwhile
/// has its descriptor copied into children.
private final class SpawnLoad: @unchecked Sendable {
    private let lock = NSLock()
    private var stopping = false
    private var count = 0
    private let finished = DispatchGroup()

    init(threads: Int) {
        for _ in 0..<threads {
            finished.enter()
            Thread { [self] in
                let path = strdup("/usr/bin/true")
                defer { free(path) }
                let arguments: [UnsafeMutablePointer<CChar>?] = [path, nil]
                let environment: [UnsafeMutablePointer<CChar>?] = [nil]
                while !lock.withLock({ stopping }) {
                    var pid: pid_t = 0
                    guard posix_spawn(&pid, "/usr/bin/true", nil, nil, arguments, environment) == 0 else { continue }
                    var status: Int32 = 0
                    while waitpid(pid, &status, 0) < 0, errno == EINTR {}
                    lock.withLock { count += 1 }
                }
                finished.leave()
            }.start()
        }
    }

    var spawns: Int { lock.withLock { count } }

    /// Stops every thread and waits for it, reaping its last child.
    func stop() {
        lock.withLock { stopping = true }
        finished.wait()
    }
}

@Suite("Live fixture: one-time setup", .offCooperativePool, .timeLimit(.minutes(1)))
struct LiveSetupTests {
    @Test func aFirstRunCreatesBothProfilesAsksOnceForEachAndRecordsThem() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        #expect(tools.adds == 2)
        #expect(tools.profiles.map(\.profile.name) == ["Fixture Gateway A", "Fixture Gateway B"])
        #expect(tools.profiles.allSatisfy { $0.profile.saved })
        // A was connected and disconnected; B's check attempt was cancelled
        // at its challenge.
        #expect(tools.profiles[0].profile.state == "disconnected")
        #expect(endedCancelled(tools.profiles[1].profile))
        #expect(state(directory) == ["profileA": "id-1", "profileB": "id-2"])
        #expect(tools.told.filter { $0.contains("type the password") }.count == 2)
        #expect(tools.told.contains { $0.contains("the code fixture-code") })
        #expect(tools.fixtureStarts == 1)
        #expect(tools.fixtureStops == 1)
        let add = try #require(tools.calls.first { $0.starts(with: ["profile", "add"]) })
        #expect(add == ["profile", "add", "--json", "--protocol", "anyconnect", "--endpoint", LiveSetup.loopbackHost() + ":18443",
                        "--username", "fixture-user", "--pin", StubTools.pins["A"]!, "--", "Fixture Gateway A"])
        #expect(!tools.calls.joined().contains("fixture-password"), "the password is never an argument")
    }

    @Test func aSecondRunChangesNothingAndAsksNothing() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        let recorded = state(directory)
        tools.calls = []
        tools.told = []
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        #expect(tools.adds == 0)
        #expect(!tools.told.contains { $0.contains("type the password") })
        #expect(state(directory) == recorded)
        // B passes at the challenge; it is never connected without input.
        #expect(endedCancelled(tools.profiles[1].profile))
        #expect(tools.calls.contains(["disconnect", "--json", "--", "id-2"]))
    }

    @Test func itResumesAfterOneProfileWasCreated() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true)
        try writeState(directory, "{\"profileA\":\"\(a)\"}")
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        #expect(tools.adds == 1)
        #expect(state(directory) == ["profileA": a, "profileB": "id-2"])
        #expect(tools.told.filter { $0.contains("type the password") }.count == 1)
    }

    @Test func itResumesWhenNoPasswordWasSaved() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let a = tools.add("Fixture Gateway A", slot: "A")
        let b = tools.add("Fixture Gateway B", slot: "B")
        try writeState(directory, "{\"profileA\":\"\(a)\",\"profileB\":\"\(b)\"}")
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        #expect(tools.adds == 0)
        #expect(tools.told.filter { $0.contains("type the password") }.count == 2)
    }

    @Test func itAsksOnlyForTheSlotWhosePasswordIsMissing() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let a = tools.add("Fixture Gateway A", slot: "A")
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        try writeState(directory, "{\"profileA\":\"\(a)\",\"profileB\":\"\(b)\"}")
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        let asked = tools.told.filter { $0.contains("type the password") }
        #expect(asked.count == 1)
        #expect(asked.first?.contains("\"Fixture Gateway A\"") == true)
    }

    @Test func aProfileCreatedBeforeTheStateWriteIsAdoptedNotCreatedAgain() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true)
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        #expect(tools.calls.filter { $0.starts(with: ["profile", "add"]) }.map(\.last) == ["Fixture Gateway B"])
        #expect(state(directory)?["profileA"] == a)
    }

    @Test func twoProfilesWithTheSlotsNameStopTheSetup() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        _ = tools.add("Fixture Gateway A", slot: "A", saved: true)
        _ = tools.add("Fixture Gateway A", slot: "A", saved: true)
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.adds == 0)
        #expect(tools.told.contains { $0.contains("more than one profile is named \"Fixture Gateway A\" (id-1, id-2)") })
        #expect(state(directory) == nil)
        #expect(tools.connects.isEmpty)
    }

    @Test(arguments: ["endpoint", "username", "pin", "protocol", "host"])
    func aSameNamedProfileThatDiffersIsNotAdopted(_ field: String) throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        _ = tools.add("Fixture Gateway A", slot: "A", saved: true) { profile in
            switch field {
            case "endpoint": profile.port = "18445"
            case "username": profile.username = "someone"
            case "pin": profile.pin = StubTools.pins["B"]!
            case "protocol": profile.engineProtocol = "globalProtect"
            default: profile.host = "vpn.example.com"
            }
        }
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.adds == 0)
        let expected = field == "host" ? "endpoint" : field
        #expect(tools.told.contains { $0.contains("differs in: " + expected) })
        #expect(state(directory) == nil)
    }

    @Test func aRecordedProfileThatDisappearedStopsTheSetup() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        try writeState(directory, "{\"profileA\":\"id-gone\"}")
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.adds == 0)
        #expect(tools.told.contains { $0.contains("no longer exists") })
        #expect(state(directory) == ["profileA": "id-gone"])
    }

    @Test(arguments: ["endpoint", "username", "pin"])
    func aRecordedProfileThatNoLongerMatchesStopsTheSetup(_ field: String) throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true) { profile in
            switch field {
            case "endpoint": profile.port = "443"
            case "username": profile.username = "someone"
            default: profile.pin = StubTools.pins["B"]!
            }
        }
        try writeState(directory, "{\"profileA\":\"\(a)\"}")
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.adds == 0)
        #expect(tools.connects.isEmpty)
        #expect(tools.told.contains { $0.contains("differs in: " + field) })
    }

    @Test func aSecondSetupExitsAtOnceWithoutTouchingAnything() throws {
        let directory = try TemporaryStateDirectory()
        let held = try LiveStateDirectory(path: directory.path)
        guard case .held(let lock) = LiveSetup.takeLock(in: held, owner: getuid()) else {
            Issue.record("the first lock was not taken")
            return
        }
        defer { close(lock) }
        let tools = StubTools()
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .busy)
        #expect(tools.calls.isEmpty)
        #expect(tools.fixtureStarts == 0)
        #expect(!FileManager.default.fileExists(atPath: directory.path + "/slot-a-server.key"))
    }

    /// A setup run right after another must not be refused while a process
    /// spawned elsewhere in this process still carries the first lock's
    /// descriptor: the lock is released by unlocking, not only by closing.
    @Test func aReleasedLockIsTakenAtOnceWhileOtherThreadsSpawn() throws {
        let directory = try TemporaryStateDirectory()
        let held = try LiveStateDirectory(path: directory.path)
        let spawning = SpawnLoad(threads: 4)
        defer { spawning.stop() }
        let deadline = ContinuousClock.now + .seconds(3)
        var takes = 0
        var refusals = 0
        while (takes < 800 || spawning.spawns < 100), ContinuousClock.now < deadline {
            takes += 1
            guard case .held(let lock) = LiveSetup.takeLock(in: held, owner: getuid()) else {
                refusals += 1
                continue
            }
            LiveSetup.releaseLock(lock)
        }
        spawning.stop()
        #expect(spawning.spawns >= 100, "the takes overlapped spawns")
        #expect(refusals == 0, "\(refusals) of \(takes) takes refused")
    }

    @Test func thePersonNotFinishingInTimeExits3AndCancelsTheAttempt() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        tools.person = .away
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .entryNotFinished)
        #expect(endedCancelled(tools.profiles[0].profile))
        #expect(state(directory) == ["profileA": "id-1", "profileB": "id-2"])
        #expect(tools.fixtureStops == 1)
    }

    @Test func aPasswordTypedWithoutRememberIsAskedAgainThenFails() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        tools.person = .forgetsRemember
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.told.filter { $0.contains("type the password") }.count == 2)
        #expect(tools.told.contains { $0.contains("still not saved") })
        #expect(endedCancelled(tools.profiles[0].profile))
    }

    @Test func aStateDirectoryWithTheWrongModeIsRefusedBeforeAnything() throws {
        let directory = try TemporaryStateDirectory()
        #expect(chmod(directory.path, 0o755) == 0)
        defer { _ = chmod(directory.path, 0o700) }
        let tools = StubTools()
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.calls.isEmpty)
        #expect(tools.fixtureStarts == 0)
    }

    @Test func aMissingStateDirectoryIsCreatedPrivate() throws {
        let parent = try TemporaryStateDirectory()
        let path = parent.path + "/state"
        let tools = StubTools()
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: path) == .done)
        var info = stat()
        #expect(lstat(path, &info) == 0)
        #expect(info.st_mode & 0o7777 == 0o700)
        #expect(lstat(path + "/setup-state.json", &info) == 0)
        #expect(info.st_mode & 0o7777 == 0o600)
    }

    // MARK: Owning the attempt

    @Test(arguments: ["waitingForChallenge", "connecting", "connected", "cleanupPending", "disconnecting"])
    func aSlotThatIsActiveOrOwesCleanupIsRefusedBeforeAnythingStarts(_ busy: String) throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true) { $0.state = busy }
        try writeState(directory, "{\"profileA\":\"\(a)\"}")
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.connects.isEmpty)
        #expect(tools.disconnects.isEmpty, "an attempt setup did not start is never cancelled")
        #expect(tools.profiles[0].profile.state == busy)
        #expect(tools.told.contains { $0.contains("\"Fixture Gateway A\" is " + busy) })
    }

    @Test func aForeignAttemptThatWinsTheRaceIsNeverCancelled() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        tools.foreignAttemptBeforeConnect = true
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .failed)
        #expect(tools.connects.count == 1)
        #expect(tools.disconnects.isEmpty)
        #expect(tools.profiles[0].profile.state == "waitingForChallenge")
        #expect(tools.told.contains { $0.contains("nothing was cancelled") })
    }

    @Test func aChallengeWithoutEvidenceFromSetupsOwnConnectIsNeverCancelled() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true)
        try writeState(directory, "{\"profileA\":\"\(a)\",\"profileB\":\"\(b)\"}")
        // Setup's connect for B is accepted but never reports an input
        // request, while the profile shows a challenge.
        tools.unprovenChallengeFor = b
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .cleanupFailed)
        #expect(!tools.disconnects.contains(["disconnect", "--json", "--", b]))
        #expect(tools.profiles[0].profile.state == "waitingForChallenge")
        #expect(tools.connectsStarted.last?.stops == 1, "setup stops only its own tool")
        #expect(tools.told.contains { $0.contains("may still be running in the app") })
    }

    // MARK: Bounded cleanup

    @Test func aCancelThatFailsIsReportedAsACleanupFailure() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true)
        try writeState(directory, "{\"profileA\":\"\(a)\",\"profileB\":\"\(b)\"}")
        tools.disconnectFails = true
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("cleanup failed:") })
    }

    @Test func aConnectThatOutlivesItsCancelIsStoppedAndReaped() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        try writeState(directory, "{\"profileB\":\"\(b)\"}")
        _ = tools.add("Fixture Gateway A", slot: "A", saved: true)
        tools.connectIgnoresCancel = true
        let started = tools.clock
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .done)
        let bConnect = try #require(tools.connectsStarted.last)
        #expect(bConnect.stops == 1)
        #expect(tools.clock - started < 5_000, "the wait for its exit is bounded")
    }

    @Test func aConnectThatCannotBeReapedIsACleanupFailure() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        try writeState(directory, "{\"profileB\":\"\(b)\"}")
        _ = tools.add("Fixture Gateway A", slot: "A", saved: true)
        tools.connectIgnoresCancel = true
        tools.connectUnreapable = true
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("cleanup failed: a zeovpn connect for \"Fixture Gateway B\" did not exit.") })
    }

    @Test(arguments: [LiveToolResult.Ending.stopped, .notReaped])
    func aZeovpnCallThatDoesNotFinishIsBounded(_ ending: LiveToolResult.Ending) throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        tools.callEnding["status"] = ending
        let outcome = LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path)
        #expect(outcome == (ending == .stopped ? .failed : .cleanupFailed))
        #expect(tools.fixtureStarts == 0)
    }

    @Test(arguments: [true, false])
    func aFixtureThatFailsReadinessIsReportedAndItsCleanupChecked(_ cleanedUp: Bool) throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        tools.fixtureStart = .failed(reason: "not-ready", cleanedUp: cleanedUp)
        let outcome = LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path)
        #expect(outcome == (cleanedUp ? .failed : .cleanupFailed))
        #expect(tools.told.contains { $0.contains("the fixture did not start (not-ready)") })
        #expect(tools.calls == [["status", "--json"]])
    }

    @Test func aFixtureThatCannotBeStoppedAtTheEndIsACleanupFailure() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        tools.fixtureStopReaps = false
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("cleanup failed: the fixture process could not be stopped.") })
    }

    // MARK: The app's attempt must be seen to end

    @Test(arguments: ["A", "B"])
    func aConnectToolThatExitsWhileTheAttemptStaysActiveIsACleanupFailure(_ slot: String) throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        // A waits for its password; B (saved) waits at its challenge.
        let id = tools.add("Fixture Gateway " + slot, slot: slot, saved: slot == "B")
        try writeState(directory, "{\"profile" + slot + "\":\"\(id)\"}")
        if slot == "B" { _ = tools.add("Fixture Gateway A", slot: "A", saved: true) }
        tools.connectLosesStream = true
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .cleanupFailed)
        #expect(!tools.disconnects.contains(["disconnect", "--json", "--", id]), "an attempt setup can no longer identify is never cancelled")
        #expect(tools.profiles[0].profile.state.hasPrefix("waitingFor"))
        #expect(tools.told.contains { $0.contains("\"Fixture Gateway " + slot + "\" is still waitingFor") })
    }

    @Test func aCancelThatLeavesTheAttemptActiveIsACleanupFailure() throws {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        try writeState(directory, "{\"profileB\":\"\(b)\"}")
        _ = tools.add("Fixture Gateway A", slot: "A", saved: true)
        tools.disconnectLeavesActive = true
        #expect(LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path) == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("is still") && $0.contains("after setup's connect ended") })
    }

    // MARK: Cancelling setup's attempt at B's challenge

    /// Runs setup with both profiles saved, so B's attempt waits at its
    /// challenge and setup cancels it, the app ending it as `ending` says.
    private func cancelAtChallenge(_ ending: StubTools.CancelEnding) throws -> (LiveSetupExit, StubTools) {
        let directory = try TemporaryStateDirectory()
        let tools = StubTools()
        let b = tools.add("Fixture Gateway B", slot: "B", saved: true)
        let a = tools.add("Fixture Gateway A", slot: "A", saved: true)
        try writeState(directory, "{\"profileA\":\"\(a)\",\"profileB\":\"\(b)\"}")
        tools.cancelEnding = ending
        return (LiveSetup(tools: tools, limits: limits()).run(stateDirectory: directory.path), tools)
    }

    @Test func aCancelThatDisconnectsWithStatus0IsAccepted() throws {
        let (outcome, tools) = try cancelAtChallenge(.disconnected)
        #expect(outcome == .done)
        #expect(tools.profiles[0].profile.state == "disconnected")
        #expect(!tools.told.contains { $0.contains("cleanup failed:") })
    }

    @Test func aCancelThatEndsTheAttemptAsUserCancelledIsAccepted() throws {
        let (outcome, tools) = try cancelAtChallenge(.userCancelled)
        #expect(outcome == .done)
        #expect(tools.profiles[0].profile.state == "failed")
        #expect(tools.profiles[0].profile.failureCause == "userCancelled")
        #expect(!tools.told.contains { $0.contains("cleanup failed:") })
        // The ending is read from the app after the disconnect, not assumed.
        let disconnect = try #require(tools.calls.firstIndex(of: ["disconnect", "--json", "--", "id-1"]))
        #expect(tools.calls[(disconnect + 1)...].contains(["status", "--json"]))
    }

    @Test func aCancelWhoseAttemptFailsForAnotherCauseIsACleanupFailure() throws {
        let (outcome, tools) = try cancelAtChallenge(.failed("gatewayUnreachable"))
        #expect(outcome == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("cleanup failed: setup's attempt for \"Fixture Gateway B\" could not be cancelled") })
    }

    @Test func aCancelWhoseAttemptDoesNotSettleIsACleanupFailure() throws {
        let (outcome, tools) = try cancelAtChallenge(.notSettled)
        #expect(outcome == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("cleanup failed: setup's attempt for \"Fixture Gateway B\" could not be cancelled") })
        #expect(tools.told.contains { $0.contains("\"Fixture Gateway B\" is still disconnecting") })
    }

    @Test func aCancelledAttemptThatOwesCleanupIsACleanupFailure() throws {
        let (outcome, tools) = try cancelAtChallenge(.cleanupOwed)
        #expect(outcome == .cleanupFailed)
        #expect(tools.told.contains { $0.contains("cleanup failed: setup's attempt for \"Fixture Gateway B\" could not be cancelled") })
    }
}

@Suite("Live fixture: the setup state file")
struct LiveSetupStateTests {
    @Test(arguments: [
        "{}", "{\"profileA\":\"id-1\"}", "{\"profileA\":\"id-1\",\"profileB\":\"id-2\"}",
    ])
    func validStatesParse(_ text: String) {
        #expect(LiveSetup.parseState(Array(text.utf8)) != nil)
    }

    @Test(arguments: [
        "", "[]", "\"x\"", "{\"profileC\":\"id\"}", "{\"profileA\":1}", "{\"profileA\":\"\"}", "{\"profileA\":null}",
        "{\"profileA\":\"a\",\"profileA\":\"b\"}", "{\"profileA\":\"\(String(repeating: "x", count: 257))\"}",
        "{\"profileA\":\"id\"} trailing",
        // A duplicate written with an escape is still a duplicate.
        "{\"profileA\":\"a\",\"profile\\u0041\":\"b\"}",
        "{\"profileA\":\"a\",}", "{\"profileA\" \"a\"}", "{\"profileA\":\"a\"", "{\"profileA\":\"a\\\"}",
        "{\"profileA\":\"a\tb\"}",
    ])
    func malformedStatesAreRefused(_ text: String) {
        #expect(LiveSetup.parseState(Array(text.utf8)) == nil)
    }

    @Test func keysAndValuesAreParsedStructurally() {
        // An ID whose text equals a key name is an ordinary value.
        #expect(LiveSetup.parseState(Array("{\"profileA\":\"profileA\",\"profileB\":\"profileA\"}".utf8))
                == ["profileA": "profileA", "profileB": "profileA"])
        // An escaped key decodes to its key.
        #expect(LiveSetup.parseState(Array("{ \"profile\\u0041\" : \"id\\\"1\" }".utf8)) == ["profileA": "id\"1"])
    }

    @Test func oversizedOrInvalidUTF8IsRefused() {
        #expect(LiveSetup.parseState(Array("{\"profileA\":\"".utf8) + [UInt8](repeating: 0x61, count: 4_100) + Array("\"}".utf8)) == nil)
        #expect(LiveSetup.parseState(Array("{\"profileA\":\"".utf8) + [0xC3, 0x28] + Array("\"}".utf8)) == nil)
    }

    @Test func aStateFileThatIsNotPrivateOrIsALinkIsRefused() throws {
        let directory = try TemporaryStateDirectory()
        try writeState(directory, "{\"profileA\":\"id-1\"}", mode: 0o644)
        let opened = try LiveStateDirectory(path: directory.path)
        guard case .refused = LiveSetup.readState(in: opened, owner: getuid()) else {
            Issue.record("a world-readable state file was read")
            return
        }
        let path = directory.path + "/setup-state.json"
        #expect(unlink(path) == 0)
        let other = try TemporaryStateDirectory()
        try writeState(other, "{\"profileA\":\"id-1\"}")
        #expect(symlink(other.path + "/setup-state.json", path) == 0)
        guard case .refused = LiveSetup.readState(in: opened, owner: getuid()) else {
            Issue.record("a symlinked state file was followed")
            return
        }
    }

    @Test func writesAreAtomicAndPrivate() throws {
        let directory = try TemporaryStateDirectory()
        let opened = try LiveStateDirectory(path: directory.path)
        #expect(LiveSetup.writeState(["profileA": "id-1"], in: opened))
        #expect(LiveSetup.writeState(["profileA": "id-1", "profileB": "id-2"], in: opened))
        #expect(state(directory) == ["profileA": "id-1", "profileB": "id-2"])
        let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        #expect(names == ["setup-state.json"], "no temporary file is left behind")
        guard case .read(let read) = LiveSetup.readState(in: opened, owner: getuid()) else {
            Issue.record("the written state was not read back")
            return
        }
        #expect(read == ["profileA": "id-1", "profileB": "id-2"])
    }
}

@Suite("Live fixture: the setup script's guards", .offCooperativePool)
struct LiveSetupScriptTests {
    /// The repository root, from this file's path.
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().path

    /// Runs the script with `id` replaced by a stub that prints the given
    /// user ID; the stub is a fixed literal script.
    static func run(uid: String) throws -> Int32 {
        let stubs = try TemporaryStateDirectory()
        let id = stubs.path + "/id"
        try Data("#!/bin/sh\necho \(uid)\n".utf8).write(to: URL(fileURLWithPath: id))
        #expect(chmod(id, 0o755) == 0)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [root + "/Scripts/setup-live-fixtures"]
        process.environment = ["PATH": stubs.path + ":/usr/bin:/bin", "HOME": stubs.path]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus
    }

    @Test func rootIsRefusedFirst() throws {
        #expect(try Self.run(uid: "0") == 77)
    }

    @Test func aRunWithoutATerminalIsRefusedBeforeAnything() throws {
        #expect(try Self.run(uid: "501") == 64)
    }
}

@Suite("Live fixture: reading the fixture's readiness lines")
struct LiveSetupReadinessTests {
    static let pin = "pin-sha256:" + String(repeating: "A", count: 43) + "="

    @Test func aReadyLineGivesTheSlotAndPin() {
        let line = LiveGatewayOutput.readyLine(slot: "B", port: 18444, pin: Self.pin)
        #expect(LiveSetupProcessTools.parse(Array(line.utf8)) == .ready(slot: "B", pin: Self.pin))
    }

    @Test func aFailureLineGivesOnlyItsFixedReason() {
        let line = "{\"caseID\":\"desktop-gateway\",\"reason\":\"port-unavailable\",\"status\":\"fail\"}"
        #expect(LiveSetupProcessTools.parse(Array(line.utf8)) == .failure("port-unavailable"))
    }

    @Test(arguments: [
        "{\"event\":\"ready\",\"pin\":\"sha1:x\",\"port\":1,\"slot\":\"A\"}",
        "{\"event\":\"ready\",\"pin\":\"pin-sha256:x\",\"port\":1,\"slot\":\"AB\"}",
        "{\"status\":\"fail\",\"reason\":\"Text With Spaces\"}",
        "{\"event\":\"login-accepted\",\"slot\":\"A\"}",
        "not json",
    ])
    func anythingElseIsIgnored(_ line: String) {
        #expect(LiveSetupProcessTools.parse(Array(line.utf8)) == .other)
    }
}

/// The real process tools against fixed literal scripts: every read and wait
/// is bounded, and every child is reaped.
@Suite("Live fixture: the setup's process bounds", .serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct LiveSetupProcessTests {
    /// Writes a fixed script; the content is a literal in each test.
    static func script(_ directory: TemporaryStateDirectory, _ name: String, _ body: String) throws -> String {
        let path = directory.path + "/" + name
        try Data(("#!/bin/sh\n" + body + "\n").utf8).write(to: URL(fileURLWithPath: path))
        try #require(chmod(path, 0o700) == 0)
        return path
    }

    static func gone(_ pid: pid_t) -> Bool { kill(pid, 0) != 0 && errno == ESRCH }

    /// Eight writers that together write faster than one reader drains.
    /// They end with the script (TERM is passed on) or, failing that, on
    /// SIGPIPE once the reading end closes.
    static func writers(toError: Bool) -> String {
        let redirect = toError ? " >&2" : ""
        return "trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM\n"
            + "for i in 1 2 3 4 5 6 7 8; do /usr/bin/yes x" + redirect + " & done\nwait"
    }

    @Test func aZeovpnCallThatHangsIsStoppedAtItsDeadline() throws {
        let directory = try TemporaryStateDirectory()
        let hang = try Self.script(directory, "hang", "exec /bin/sleep 30")
        let tools = LiveSetupProcessTools(zeovpnPath: hang, fixturePath: hang)
        let start = tools.now()
        let result = tools.zeovpn(["status", "--json"], milliseconds: 500)
        #expect(result.ending == .stopped)
        #expect(tools.now() - start < 5_000)
    }

    @Test func aZeovpnCallThatIgnoresSIGTERMIsKilled() throws {
        let directory = try TemporaryStateDirectory()
        let stubborn = try Self.script(directory, "stubborn", "trap '' TERM\nwhile :; do /bin/sleep 1; done")
        let tools = LiveSetupProcessTools(zeovpnPath: stubborn, fixturePath: stubborn)
        #expect(tools.zeovpn(["status"], milliseconds: 300).ending == .stopped)
    }

    @Test func aZeovpnCallWithEndlessOutputIsCutAtTheBound() throws {
        let tools = LiveSetupProcessTools(zeovpnPath: "/usr/bin/yes", fixturePath: "/usr/bin/yes")
        let start = tools.now()
        let result = tools.zeovpn(["status"], milliseconds: 20_000)
        #expect(result.ending == .stopped)
        #expect(result.output.isEmpty)
        #expect(tools.now() - start < 15_000)
    }

    @Test func aZeovpnCallThatFinishesGivesItsOutputAndStatus() throws {
        let directory = try TemporaryStateDirectory()
        let answer = try Self.script(directory, "answer", "echo \"{}\"\nexit 3")
        let tools = LiveSetupProcessTools(zeovpnPath: answer, fixturePath: answer)
        #expect(tools.zeovpn(["status"], milliseconds: 10_000) == LiveToolResult(exit: 3, output: "{}\n"))
    }

    @Test func aBackgroundConnectIsStoppedAndReapedAndItsNoticesRead() throws {
        let directory = try TemporaryStateDirectory()
        let connect = try Self.script(directory, "connect", "echo 'zeovpn: X needs input in the app: open Zeo VPN Bar and select X.' >&2\nexec /bin/sleep 30")
        let tools = LiveSetupProcessTools(zeovpnPath: connect, fixturePath: connect)
        let child = tools.startZeovpn(["connect", "--", "id"])
        #expect(eventually(seconds: 5) { child.errorLines() == [LiveSetup.inputNotice("X")] })
        #expect(child.exitStatus() == nil)
        #expect(child.stop())
        #expect(child.exitStatus() != nil)
    }

    @Test func oneDrainReadsABoundedAmountEvenWhenMoreIsReady() throws {
        // A regular file is always ready, unlike a pipe, which a writer
        // must refill: so the bound itself is what stops the drain.
        let directory = try TemporaryStateDirectory()
        let path = directory.path + "/ready"
        try Data(repeating: 0x78, count: 1_048_576).write(to: URL(fileURLWithPath: path))
        let fd = open(path, O_RDONLY | O_CLOEXEC)
        try #require(fd >= 0)
        defer { close(fd) }
        let drained = LiveSetupProcessTools.drainReady(fd)
        #expect(drained.reads == LiveSetupProcessTools.drainReadsPerCall)
        #expect(drained.bytes.count == LiveSetupProcessTools.drainReadsPerCall * 65_536)
        #expect(!drained.ended)
        #expect(lseek(fd, 0, SEEK_CUR) == off_t(drained.bytes.count))
    }

    @Test func aConnectThatWritesWithoutEndNeverStallsItsCaller() throws {
        let directory = try TemporaryStateDirectory()
        let noisy = try Self.script(directory, "noisy", Self.writers(toError: true))
        let tools = LiveSetupProcessTools(zeovpnPath: noisy, fixturePath: noisy)
        let child = tools.startZeovpn(["connect", "--", "id"])
        let start = tools.now()
        for _ in 0..<20 {
            #expect(child.exitStatus() == nil)
            #expect(child.errorLines().count <= 64)
        }
        // How much one drain reads is counted in the test above. This limit is
        // only for a caller that is stuck: under Thread Sanitizer on a slow
        // Mac the 10 MB here took almost 5 seconds.
        #expect(tools.now() - start < 30_000, "the caller is not stuck")
        #expect(child.stop())
        #expect(child.exitStatus() != nil)
    }

    @Test func aReadyFixtureThatWritesWithoutEndStillStops() throws {
        let directory = try TemporaryStateDirectory()
        let noisy = try Self.script(
            directory, "noisy-fixture",
            "echo '{\"event\":\"ready\",\"pin\":\"pin-sha256:a\",\"port\":1,\"slot\":\"A\"}'\n"
            + "echo '{\"event\":\"ready\",\"pin\":\"pin-sha256:b\",\"port\":2,\"slot\":\"B\"}'\n" + Self.writers(toError: false)
        )
        let tools = LiveSetupProcessTools(zeovpnPath: noisy, fixturePath: noisy, readyMilliseconds: 10_000)
        #expect(tools.startFixture(stateDirectory: directory.path) == .ready(["A": "pin-sha256:a", "B": "pin-sha256:b"]))
        let start = tools.now()
        for _ in 0..<20 { tools.pause(milliseconds: 1) }
        #expect(tools.now() - start < 30_000, "the caller is not stuck")
        let pid = try #require(tools.fixtureProcessID)
        #expect(tools.stopFixture())
        #expect(Self.gone(pid))
    }

    @Test func readyLinesAndABurstInOneReadAreStillReady() throws {
        let directory = try TemporaryStateDirectory()
        let burst = directory.path + "/burst"
        let ready = "{\"event\":\"ready\",\"pin\":\"pin-sha256:a\",\"port\":1,\"slot\":\"A\"}\n"
            + "{\"event\":\"ready\",\"pin\":\"pin-sha256:b\",\"port\":2,\"slot\":\"B\"}\n"
        try Data((ready + String(repeating: "x\n", count: 15_000)).utf8).write(to: URL(fileURLWithPath: burst))
        let fixture = try Self.script(directory, "burst-fixture", "cat '\(burst)'\nexec /bin/sleep 30")
        let tools = LiveSetupProcessTools(zeovpnPath: fixture, fixturePath: fixture, readyMilliseconds: 10_000)
        #expect(tools.startFixture(stateDirectory: directory.path) == .ready(["A": "pin-sha256:a", "B": "pin-sha256:b"]))
        let pid = try #require(tools.fixtureProcessID)
        #expect(tools.stopFixture())
        #expect(Self.gone(pid))
    }

    @Test func anOverlongUnfinishedLineIsNotReady() throws {
        let directory = try TemporaryStateDirectory()
        let long = directory.path + "/long"
        try Data(String(repeating: "x", count: 20_000).utf8).write(to: URL(fileURLWithPath: long))
        let fixture = try Self.script(directory, "long-fixture", "cat '\(long)'\nexec /bin/sleep 30")
        let tools = LiveSetupProcessTools(zeovpnPath: fixture, fixturePath: fixture, readyMilliseconds: 10_000)
        let start = tools.now()
        #expect(tools.startFixture(stateDirectory: directory.path) == .failed(reason: "not-ready", cleanedUp: true))
        #expect(tools.now() - start < 5_000, "the line bound ends the wait, not the deadline")
        #expect(tools.fixtureProcessID == nil)
    }

    @Test func anOverlongFinishedLineIsNotReady() throws {
        let directory = try TemporaryStateDirectory()
        let long = directory.path + "/long-line"
        let ready = "{\"event\":\"ready\",\"pin\":\"pin-sha256:a\",\"port\":1,\"slot\":\"A\"}\n"
        try Data((ready + String(repeating: "x", count: 20_000) + "\n").utf8).write(to: URL(fileURLWithPath: long))
        let fixture = try Self.script(directory, "long-line-fixture", "cat '\(long)'\nexec /bin/sleep 30")
        let tools = LiveSetupProcessTools(zeovpnPath: fixture, fixturePath: fixture, readyMilliseconds: 10_000)
        let start = tools.now()
        #expect(tools.startFixture(stateDirectory: directory.path) == .failed(reason: "not-ready", cleanedUp: true))
        #expect(tools.now() - start < 5_000, "the line bound ends the wait, not the deadline")
        #expect(tools.fixtureProcessID == nil)
    }

    @Test func aFixtureThatNeverBecomesReadyIsStoppedAndReaped() throws {
        let directory = try TemporaryStateDirectory()
        // Ignores end of input, so stopping it needs a signal.
        let silent = try Self.script(directory, "silent", "exec /bin/sleep 30")
        let tools = LiveSetupProcessTools(zeovpnPath: silent, fixturePath: silent, readyMilliseconds: 300)
        #expect(tools.startFixture(stateDirectory: directory.path) == .failed(reason: "not-ready", cleanedUp: true))
        #expect(tools.fixtureProcessID == nil)
    }

    @Test func aFixtureThatReportsAFailureIsStoppedAndReaped() throws {
        let directory = try TemporaryStateDirectory()
        let failing = try Self.script(
            directory, "failing",
            "echo '{\"caseID\":\"desktop-gateway\",\"reason\":\"port-unavailable\",\"status\":\"fail\"}'\nexec /bin/sleep 30"
        )
        let tools = LiveSetupProcessTools(zeovpnPath: failing, fixturePath: failing, readyMilliseconds: 10_000)
        #expect(tools.startFixture(stateDirectory: directory.path) == .failed(reason: "port-unavailable", cleanedUp: true))
        #expect(tools.fixtureProcessID == nil)
    }

    @Test func aReadyFixtureStopsOnEndOfInput() throws {
        let directory = try TemporaryStateDirectory()
        let ready = try Self.script(
            directory, "ready",
            "echo '{\"event\":\"ready\",\"pin\":\"pin-sha256:a\",\"port\":1,\"slot\":\"A\"}'\n"
            + "echo '{\"event\":\"ready\",\"pin\":\"pin-sha256:b\",\"port\":2,\"slot\":\"B\"}'\nexec /bin/cat >/dev/null"
        )
        let tools = LiveSetupProcessTools(zeovpnPath: ready, fixturePath: ready, readyMilliseconds: 10_000)
        #expect(tools.startFixture(stateDirectory: directory.path) == .ready(["A": "pin-sha256:a", "B": "pin-sha256:b"]))
        let pid = try #require(tools.fixtureProcessID)
        #expect(tools.stopFixture())
        #expect(Self.gone(pid))
    }
}
