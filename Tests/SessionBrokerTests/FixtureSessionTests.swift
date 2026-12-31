import Darwin
@testable import FixtureDNSActivationStore
import FixtureDNSRecord
import Foundation
import SessionBrokerCore
@testable import SessionBrokerRuntime
import TestFolders
import Testing

// MARK: Fakes

private func pin(_ letter: Character) -> String { "pin-sha256:" + String(repeating: letter, count: 43) + "=" }

private func readyLine(_ slot: FixtureDNSSlot, _ letter: Character) -> String {
    #"{"dnsDomains":["\#(slot.domain)"],"dnsServers":["\#(slot.server)"],"event":"ready","pin":"\#(pin(letter))","#
        + #""port":\#(slot.port),"slot":"\#(slot.name)"}"#
}

private let readiness = "printf '%s\\n' '\(readyLine(.a, "A"))' '\(readyLine(.b, "E"))'"
private let stoppedOnEOF = "cat >/dev/null\nprintf '%s\\n' '{\"event\":\"stopped\",\"reason\":\"end-of-input\"}'"

/// Starts `/bin/sh -c script` with the broker's pipe layout, as the test user.
final class ScriptLauncher: FixtureLaunching, @unchecked Sendable {
    let script: String
    private let lock = NSLock()
    private var pids: [pid_t] = []

    init(script: String) { self.script = script }

    var started: [pid_t] { lock.withLock { pids } }

    func start(executable: String, stateDirectory: String, user: InvokingUser, errorLog: Int32) throws -> FixtureChild {
        var input: [Int32] = [-1, -1], output: [Int32] = [-1, -1]
        guard pipe(&input) == 0, pipe(&output) == 0 else { throw FixtureLaunchFailure.pipe(errno) }
        for fd in input + output { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attributes)
        defer {
            posix_spawn_file_actions_destroy(&actions)
            posix_spawnattr_destroy(&attributes)
        }
        posix_spawn_file_actions_adddup2(&actions, input[0], 0)
        posix_spawn_file_actions_adddup2(&actions, output[1], 1)
        posix_spawn_file_actions_adddup2(&actions, errorLog, 2)
        // Its own process group, no blocked signals and default actions, as
        // the production spawner makes it.
        var mask = sigset_t()
        var defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL)
        sigdelset(&defaults, SIGSTOP)
        posix_spawnattr_setpgroup(&attributes, 0)
        posix_spawnattr_setsigmask(&attributes, &mask)
        posix_spawnattr_setsigdefault(&attributes, &defaults)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP
                                                    | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
        let arguments: [UnsafeMutablePointer<CChar>?] = [strdup("sh"), strdup("-c"), strdup(script), nil]
        defer { arguments.forEach { free($0) } }
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, "/bin/sh", &actions, &attributes, arguments, environ)
        close(input[0]); close(output[1])
        guard spawned == 0 else {
            close(input[1]); close(output[0])
            throw FixtureLaunchFailure.spawn(spawned)
        }
        lock.withLock { pids.append(pid) }
        return FixtureChild(pid: pid, input: input[1], output: output[0])
    }

    func readReadiness(from output: Int32, within limit: Duration) throws
        -> (ready: [String: FixtureSlotReady], rest: [UInt8]) {
        try FixtureLaunch.readReadiness(from: output, within: limit)
    }
}

/// Answers from `respond` (1-based call number), after `delay`.
final class FakeResidue: FixtureDNSResidueChecking, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    var delay: Duration = .zero
    var respond: @Sendable (Int) throws -> [String] = { _ in [] }
    var count: Int { lock.withLock { calls } }

    func residue(until deadline: ContinuousClock.Instant) throws -> [String] {
        let call = lock.withLock { calls += 1; return calls }
        if delay > .zero { Thread.sleep(forTimeInterval: delay.seconds) }
        return try respond(call)
    }
}

private struct FixedProbe: FixtureOwnerProbing {
    let answer: FixtureOwnerState
    func state(of owner: FixtureDNSActivation.Owner) -> FixtureOwnerState { answer }
}

private let profileA = "6f9619ff-8b86-4011-b42d-00c04fc964ff"
private let profileB = "0e984725-c51c-4bf4-9960-e1c80e27aba0"

/// One fixture DNS session: a private state directory with the setup state,
/// a private helper root, and a scripted fixture.
private final class FixtureCase: @unchecked Sendable {
    let base: String
    let stateDirectory: String
    let helperRoot: String
    let launcher: ScriptLauncher
    let residue = FakeResidue()
    let harness: SessionHarness

    var record: String { helperRoot + "/" + FixtureDNSStore.directoryName + "/" + FixtureDNSStore.recordName }
    var recordPresent: Bool { access(record, F_OK) == 0 }
    var cue: String { base + "/cue" }

    init(script: String, setupState: String? = nil, probe: FixtureOwnerState = .alive,
         window: Duration = .seconds(2), configure: (inout FixtureDNSRuntime, FixtureCase.Box) -> Void = { _, _ in }) throws {
        var template = Array((TestFolders.run.path + "/fixture-session-XXXXXX").utf8CString)
        base = String(cString: try #require(mkdtemp(&template)))
        stateDirectory = base + "/state"
        helperRoot = base + "/helper"
        #expect(mkdir(stateDirectory, 0o700) == 0 && mkdir(helperRoot, 0o700) == 0)
        let state = setupState ?? #"{"profileA":"\#(profileA)","profileB":"\#(profileB)"}"#
        let statePath = stateDirectory + "/" + FixtureSetupState.fileName
        #expect(FileManager.default.createFile(atPath: statePath, contents: Data(state.utf8)) && chmod(statePath, 0o600) == 0)
        launcher = ScriptLauncher(script: script.replacingOccurrences(of: "$CUE", with: base + "/cue"))
        let manifestValue = #"{"stateDirectory":"\#(stateDirectory)","profiles":{"A":"\#(profileA)","B":"\#(profileB)"}}"#
        harness = try SessionHarness(lane: passingLane, phases: "all", fixtureDNS: manifestValue)
        var runtime = FixtureDNSRuntime(helperRoot: helperRoot, rootOwner: getuid(), user: InvokingUser(uid: getuid(), gid: getgid()),
                                        launcher: launcher, probe: FixedProbe(answer: probe), residue: residue,
                                        wallClock: { 1_800_000_000 }, readinessLimit: .seconds(5), withdrawWindow: window,
                                        withdrawInterval: .milliseconds(20), stopGrace: .seconds(2))
        configure(&runtime, Box(self))
        harness.configuration.fixtureDNS = runtime
    }

    /// Lets a runtime hook reach the case after it is built.
    final class Box: @unchecked Sendable {
        weak var value: FixtureCase?
        init(_ value: FixtureCase) { self.value = value }
    }

    deinit {
        // Only a child still unreaped by this process: a reaped PID may
        // already be another test's child.
        for pid in launcher.started {
            var status: Int32 = 0
            if waitpid(pid, &status, WNOHANG) == 0 {
                kill(pid, SIGKILL)
                _ = waitpid(pid, &status, 0)
            }
        }
        try? FileManager.default.removeItem(atPath: base)
    }

    func step(_ token: String) -> Line? { harness.step(token) }

    /// Every step before `token`, all passing.
    func steps(before token: String) -> Bool {
        let tokens = harness.staging.itineraryTokens
        guard let index = tokens.firstIndex(of: token) else { return false }
        for earlier in tokens[..<index] {
            guard harness.step(earlier)?["ok"] as? Bool == true else { return false }
        }
        return true
    }

    func touchCue() { #expect(FileManager.default.createFile(atPath: cue, contents: nil)) }
}

/// Whether `pid` is gone: reaped by the session, or never this process's.
private func reaped(_ pid: pid_t) -> Bool {
    var status: Int32 = 0
    return waitpid(pid, &status, WNOHANG) == -1 && errno == ECHILD && kill(pid, 0) == -1
}

// MARK: Pure parts

@Suite struct FixtureOutputTests {
    @Test("fixture output lines after readiness: events, the stopped line, anything else")
    func classify() {
        func line(_ text: String) -> FixtureOutputLine { FixtureOutputLine.classify(Array(text.utf8)) }
        #expect(line(#"{"event":"tunnel-open","slot":"A"}"#) == .event(kind: "tunnel-open", slot: "A"))
        #expect(line(#"{"event":"stopped","reason":"end-of-input"}"#) == .stopped(reason: "end-of-input"))
        #expect(line(#"{"event":"tunnel-open","slot":"C"}"#) == .unexpected)
        #expect(line(#"{"event":"ready","slot":"A"}"#) == .unexpected)
        #expect(line(#"{"event":"stopped","reason":"sideways"}"#) == .unexpected)
        #expect(line(readyLine(.a, "A")) == .unexpected)
        #expect(line(#"{"caseID":"desktop-gateway","reason":"x","status":"fail"}"#) == .unexpected)
        #expect(line("not json") == .unexpected)
        #expect(line(#"{"event":"tunnel-open","slot":"A","x":1}"#) == .unexpected)
        #expect(line(#"{"event":"dns-query","nonce":"n0123456789abcdef","slot":"B"}"#)
            == .dnsQuery(slot: "B", nonce: "n0123456789abcdef"))
        for bad in [#"{"event":"dns-query","slot":"A"}"#, #"{"event":"dns-query","nonce":"n0123456789ABCDEF","slot":"A"}"#,
                    #"{"event":"dns-query","nonce":"n0123456789abcde","slot":"A"}"#,
                    #"{"event":"dns-query","nonce":"x0123456789abcdef","slot":"A"}"#,
                    #"{"event":"dns-query","nonce":"n0123456789abcdef","slot":"C"}"#,
                    #"{"event":"dns-query","nonce":["n0123456789abcdef"],"slot":"A"}"#,
                    #"{"event":"tunnel-open","nonce":"n0123456789abcdef","slot":"A"}"#,
                    #"{"event":"dns-query","nonce":"n0123456789abcdef","slot":"A","x":1}"#] {
            #expect(line(bad) == .unexpected, "\(bad)")
        }
    }

    @Test("the setup state must name exactly the manifest's canonical IDs")
    func setupState() {
        let bound = ManifestFixtureDNS(stateDirectory: "/x", profileA: profileA, profileB: profileB)
        func verify(_ text: String) -> FixtureSetupState.Failure? {
            do { try FixtureSetupState.verify(Array(text.utf8), against: bound) } catch { return error }
            return nil
        }
        #expect(verify(#"{"profileA":"\#(profileA)","profileB":"\#(profileB)"}"#) == nil)
        #expect(verify(#"{"profileA":"\#(profileA.uppercased())","profileB":"\#(profileB)"}"#) == .notCanonical)
        #expect(verify(#"{"profileA":"\#(profileB)","profileB":"\#(profileA)"}"#) == .mismatch)
        #expect(verify(#"{"profileA":"\#(profileA)","profileB":"\#(profileA)"}"#) == .sameProfile)
        #expect(verify(#"{"profileA":"\#(profileA)"}"#) == .keys)
        #expect(verify(#"{"profileA":"\#(profileA)","profileB":"\#(profileB)","x":1}"#) == .keys)
        #expect(verify("[]") == .malformed)
    }

    @Test("leftovers: server, partner and /31 routes, kernel rows included, and resolvers in any section")
    func residue() throws {
        let table = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            203.0.113.1        UGScg                 en0
        192.0.2.52/31      link#1             UGSc                  lo0
        198.51.100.53      link#20            UHWIi               utun9
        203.0.113.7        link#4             UHLWIi                en0

        Internet6:
        Destination        Gateway            Flags               Netif Expire
        ::1                ::1                UHL                   lo0

        """
        // The baseline parser drops the cloned row; the leftover check keeps it.
        #expect(!(try SnapshotParsers.routes(table)).contains { $0.destination == "198.51.100.53" })
        let routes = try SnapshotParsers.routes(table, keepingKernelRows: true)
        let resolvers = try SnapshotParsers.resolvers("""
        DNS configuration

        resolver #1
          nameserver[0] : 203.0.113.53

        DNS configuration (for scoped queries)

        resolver #1
          search domain[0] : b.fixture.test
          nameserver[0] : 198.51.100.53

        """) + ["resolver-file a.fixture.test 00"]
        let leftovers = FixtureDNSResidue.leftovers(routes: routes, resolvers: resolvers)
        #expect(leftovers.count == 4)
        #expect(leftovers.contains { $0.contains("192.0.2.52/31") })
        #expect(leftovers.contains { $0.contains("198.51.100.53") && $0.hasPrefix("route") })
        #expect(leftovers.contains { $0.hasPrefix("resolver: DNS configuration (for scoped queries)") })
        #expect(leftovers.contains { $0.contains("resolver-file a.fixture.test") })
        #expect(FixtureDNSResidue.leftovers(routes: try SnapshotParsers.routes(table).filter { !$0.destination.hasPrefix("19") },
                                            resolvers: resolvers.filter { $0.contains("203.0.113.53") }).isEmpty)
    }

    @Test("a withdrawal check refuses a cut scutil answer that the baseline parser would read as clean")
    func strictResolvers() throws {
        let block = "resolver #1\n  nameserver[0] : 203.0.113.1\n  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n"
        let complete = "DNS configuration\n\n" + block + "\nDNS configuration (for scoped queries)\n\n" + block
        #expect(try FixtureDNSResidue.strictResolvers(complete) == (try SnapshotParsers.resolvers(complete)))
        let cut = "DNS configuration\n\n" + block + "\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 203.0.113.1\n"
        let cuts = [
            "DNS configuration\n",
            "DNS configuration\n\n" + block,
            cut,
            String(complete.dropLast()),
            complete.replacingOccurrences(of: "\n\nresolver #1\n  nameserver[0] : 203.0.113.1\n  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n\nDNS",
                                          with: "\n\nresolver #2\n  flags : x\n  reach : y\n\nDNS"),
        ]
        for text in cuts {
            #expect(throws: SnapshotFailure.self) { try FixtureDNSResidue.strictResolvers(text) }
        }
        // What the baseline parser makes of the cut answer: clean.
        #expect(FixtureDNSResidue.leftovers(routes: [], resolvers: try SnapshotParsers.resolvers(cut)).isEmpty)
    }

    @Test("the system check uses the strict scutil parse")
    func systemCheckIsStrict() throws {
        var template = Array((TestFolders.run.path + "/fixture-tools-XXXXXX").utf8CString)
        let directory = String(cString: try #require(mkdtemp(&template)))
        defer { try? FileManager.default.removeItem(atPath: directory) }
        func tool(_ name: String, _ text: String) throws -> String {
            let path = directory + "/" + name
            try Data(("#!/bin/sh\nprintf '%s' '" + text + "'\n").utf8).write(to: URL(fileURLWithPath: path))
            #expect(chmod(path, 0o755) == 0)
            return path
        }
        var check = SystemFixtureDNSResidue()
        check.netstat = try tool("netstat", "Routing tables\n\nInternet:\nDestination Gateway Flags Netif\ndefault 203.0.113.1 UGScg en0\n\n"
            + "Internet6:\nDestination Gateway Flags Netif\n::1 ::1 UHL lo0\n")
        check.scutil = try tool("scutil", "DNS configuration\n")
        check.resolverDirectory = directory + "/none"
        #expect(throws: SnapshotFailure.self) { try check.residue(until: ContinuousClock.now.advanced(by: .seconds(20))) }
    }

    @Test("the system check reads resolver file contents, whatever the file is called")
    func resolverFileContents() throws {
        var template = Array((TestFolders.run.path + "/fixture-tools-XXXXXX").utf8CString)
        let directory = String(cString: try #require(mkdtemp(&template)))
        defer { try? FileManager.default.removeItem(atPath: directory) }
        func tool(_ name: String, _ text: String) throws -> String {
            let path = directory + "/" + name
            try Data(("#!/bin/sh\nprintf '%s' '" + text + "'\n").utf8).write(to: URL(fileURLWithPath: path))
            #expect(chmod(path, 0o755) == 0)
            return path
        }
        let block = "resolver #1\n  nameserver[0] : 203.0.113.1\n  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n"
        var check = SystemFixtureDNSResidue()
        check.netstat = try tool("netstat", "Routing tables\n\nInternet:\nDestination Gateway Flags Netif\ndefault 203.0.113.1 UGScg en0\n\n"
            + "Internet6:\nDestination Gateway Flags Netif\n::1 ::1 UHL lo0\n")
        check.scutil = try tool("scutil", "DNS configuration\n\n" + block + "\nDNS configuration (for scoped queries)\n\n" + block)
        check.resolverDirectory = directory + "/resolver"
        #expect(mkdir(check.resolverDirectory, 0o755) == 0)
        let deadline = { ContinuousClock.now.advanced(by: .seconds(20)) }
        #expect(try check.residue(until: deadline()).isEmpty)
        try Data("nameserver 198.51.100.53\n".utf8).write(to: URL(fileURLWithPath: check.resolverDirectory + "/other.test"))
        let leftovers = try check.residue(until: deadline())
        #expect(leftovers.count == 1 && leftovers[0].contains("resolver-file other.test"))
    }

    @Test("the system check starts no tool without its time and its kill allowance")
    func residueOutOfTime() {
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(1_500))
        #expect(throws: FixtureDNSResidueFailure.outOfTime) { try SystemFixtureDNSResidue().residue(until: deadline) }
    }
}

// MARK: Sessions

@Suite(.timeLimit(.minutes(2))) struct FixtureSessionTests {
    @Test("start, activate, relay events, withdraw, stop: the record exists only between activate and withdraw")
    func happyPath() async throws {
        let test = try FixtureCase(script: readiness + "\nprintf '%s\\n' '{\"event\":\"tunnel-open\",\"slot\":\"A\"}'"
            + " '{\"event\":\"dns-query\",\"nonce\":\"n0123456789abcdef\",\"slot\":\"A\"}'\n" + stoppedOnEOF)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-start") })
        let start = try #require(await offPool { test.step("fixture-start") })
        #expect(start["ok"] as? Bool == true)
        #expect(start["pins"] as? [String: String] == ["A": pin("A"), "B": pin("E")])
        let activate = try #require(await offPool { test.step("fixture-dns-activate") })
        #expect(activate["ok"] as? Bool == true)
        #expect(activate["expiresAt"] as? Int == 1_800_000_000 + 7_200)
        let record = try FixtureDNSActivation.parse(try Data(contentsOf: URL(fileURLWithPath: test.record)), now: 1_800_000_000)
        #expect(record.entries.map(\.profileID.rawValue).sorted() == [profileA, profileB].sorted())
        #expect(record.owner.pid == getpid())
        let event = await offPool { test.harness.output.wait { $0["event"] as? String == "fixture-event" } }
        #expect(event?["kind"] as? String == "tunnel-open" && event?["slot"] as? String == "A" && event?["seq"] as? Int == 1)
        // A receipt is relayed with its nonce, in the same numbering.
        let receipt = await offPool { test.harness.output.wait { $0["kind"] as? String == "dns-query" } }
        #expect(receipt?["event"] as? String == "fixture-event" && receipt?["slot"] as? String == "A"
            && receipt?["seq"] as? Int == 2 && receipt?["nonce"] as? String == "n0123456789abcdef")
        #expect(receipt.map { Set($0.fields.keys) } == ["event", "kind", "slot", "seq", "nonce"])
        #expect(await offPool { test.step("wait-fixture-checks") }?["ok"] as? Bool == true)
        #expect(await offPool { test.step("fixture-dns-withdraw") }?["ok"] as? Bool == true)
        #expect(!test.recordPresent)
        let stop = try #require(await offPool { test.step("fixture-stop") })
        #expect(stop["ok"] as? Bool == true)
        #expect(stop["waitStatus"] as? Int == 0 && stop["fixtureEvents"] as? Int == 2)
        let rest = test.harness.staging.itineraryTokens.drop { $0 != "fixture-stop" }.dropFirst()
        for token in rest { #expect(await offPool { test.step(token) }?["ok"] as? Bool == true) }
        #expect(await offPool { test.harness.outcome() } == .completed)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a setup state that does not name the manifest's IDs starts nothing")
    func setupStateMismatch() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF,
                                   setupState: #"{"profileA":"\#(profileB)","profileB":"\#(profileA)"}"#)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-start") })
        let start = try #require(await offPool { test.step("fixture-start") })
        #expect(start["ok"] as? Bool == false)
        #expect((start["detail"] as? String)?.contains("mismatch") == true)
        #expect(test.launcher.started.isEmpty)
        #expect(isEnded(await offPool { test.harness.outcome() }))
    }

    @Test("a refused readiness reaps the child and fails the step")
    func readinessFailure() async throws {
        let test = try FixtureCase(script: #"printf '%s\n' '{"caseID":"desktop-gateway","reason":"port-unavailable","status":"fail"}'"#
            + "\nsleep 30")
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-start") })
        let start = try #require(await offPool { test.step("fixture-start") })
        #expect(start["ok"] as? Bool == false)
        #expect((start["detail"] as? String)?.contains("port-unavailable") == true)
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.count == 1 && test.launcher.started.allSatisfy(reaped))
    }

    @Test("losing the fixture while the runner is silent revokes the record and ends the session as a safety stop")
    func lossWithSilentRunner() async throws {
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\nexit 3")
        test.harness.start()
        #expect(await offPool { test.steps(before: "wait-fixture-checks") })
        #expect(await offPool { test.step("wait-fixture-checks") }?["ok"] as? Bool == true)
        #expect(test.recordPresent)
        test.touchCue()
        let lost = try #require(await offPool { test.harness.output.wait { $0["event"] as? String == "fixture-lost" } })
        #expect(lost["revoked"] as? Bool == true)
        // The output can end before the exit is reaped; then the stop
        // reports the status instead.
        #expect(lost["waitStatus"] == nil || lost["waitStatus"] as? Int == 3 << 8)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(!test.recordPresent)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a fixture that exits while activation holds the lock is seen after the write, and nothing is left")
    func exitDuringActivation() async throws {
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\nexit 4") { runtime, box in
            runtime.afterActivationWrite = {
                guard let test = box.value, let pid = test.launcher.started.first else { return }
                test.touchCue()
                // Until it can be reaped, without reaping it.
                var info = siginfo_t()
                while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) != 0 && errno == EINTR {}
            }
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        let activate = try #require(await offPool { test.step("fixture-dns-activate") })
        #expect(activate["ok"] as? Bool == false)
        #expect((activate["detail"] as? String)?.contains("fixture lost during activation") == true)
        #expect(!test.recordPresent)
        let outcome = await offPool { test.harness.outcome() }
        #expect(outcome != .completed && outcome != nil)
        #expect(!test.recordPresent)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("the monitor withdraws the record before it reports the loss")
    func revokeBeforeReport() async throws {
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\nexit 5")
        let runtime = try #require(test.harness.configuration.fixtureDNS)
        let errorLog = open("/dev/null", O_WRONLY | O_CLOEXEC)
        defer { close(errorLog) }
        let child = try test.launcher.start(executable: "", stateDirectory: test.stateDirectory, user: runtime.user, errorLog: errorLog)
        let controller = FixtureController(child: child, runtime: runtime)
        let ready = try FixtureLaunch.readReadiness(from: child.output, within: .seconds(5))
        let seen = ResultBox<String>()
        let record = test.record
        var pipeEnds: [Int32] = [-1, -1]
        #expect(pipe(&pipeEnds) == 0)
        let output = BrokerOutput(fd: pipeEnds[1])
        defer {
            output.finish(timeout: .seconds(2))
            close(pipeEnds[0]); close(pipeEnds[1])
        }
        #expect(controller.startMonitor(rest: ready.rest, output: output) { loss in
            seen.set("\(loss.detail) revoke=\(loss.revokeFailure ?? "ok") present=\(access(record, F_OK) == 0)")
        } == nil)
        let entries = FixtureDNSSlot.all.map { slot in
            FixtureDNSEntryInput(profileID: slot.name == "A" ? profileA : profileB, host: BrokerSession.fixtureHost, port: slot.port,
                                 serverPin: ready.ready[slot.name]!.pin, servers: [slot.server], domains: [slot.domain],
                                 unusedPartners: [slot.unusedPartner])
        }
        let owner = try #require(FixtureDNSActivation.Owner.currentProcess(runID: UUID()))
        #expect(controller.activate(entries: entries, owner: owner, window: .seconds(600), now: 1_800_000_000,
                                    deadlinePassed: { false }) == .activated)
        #expect(test.recordPresent)
        test.touchCue()
        let report = await offPool { seen.wait(.seconds(10)) }
        #expect(report?.hasSuffix("revoke=ok present=false") == true, "\(report ?? "no loss reported")")
        #expect(controller.stop().confirmed)
        controller.release()
    }

    @Test("a record is not renamed into place after the step's deadline")
    func deadlineBeforeRename() throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF)
        let runtime = try #require(test.harness.configuration.fixtureDNS)
        let errorLog = open("/dev/null", O_WRONLY | O_CLOEXEC)
        defer { close(errorLog) }
        let child = try test.launcher.start(executable: "", stateDirectory: test.stateDirectory, user: runtime.user, errorLog: errorLog)
        let controller = FixtureController(child: child, runtime: runtime)
        let ready = try FixtureLaunch.readReadiness(from: child.output, within: .seconds(5))
        let entries = FixtureDNSSlot.all.map { slot in
            FixtureDNSEntryInput(profileID: slot.name == "A" ? profileA : profileB, host: BrokerSession.fixtureHost, port: slot.port,
                                 serverPin: ready.ready[slot.name]!.pin, servers: [slot.server], domains: [slot.domain],
                                 unusedPartners: [slot.unusedPartner])
        }
        let owner = try #require(FixtureDNSActivation.Owner.currentProcess(runID: UUID()))
        let outcome = controller.activate(entries: entries, owner: owner, window: .seconds(600), now: 1_800_000_000,
                                          deadlinePassed: { true })
        guard case .failed(let detail) = outcome else { Issue.record("\(outcome)"); return }
        #expect(detail.contains("deadline passed before the rename"))
        #expect(!test.recordPresent)
        #expect(controller.stop().confirmed)
        controller.closeUnmonitoredOutput()
        controller.release()
    }

    @Test("an unexpected fixture output line is a loss")
    func unexpectedLine() async throws {
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\n"
            + "printf '%s\\n' '{\"event\":\"sideways\"}'\n" + stoppedOnEOF)
        test.harness.start()
        #expect(await offPool { test.steps(before: "wait-fixture-checks") })
        test.touchCue()
        let lost = try #require(await offPool { test.harness.output.wait { $0["event"] as? String == "fixture-lost" } })
        #expect(lost["detail"] as? String == "an unexpected fixture output line")
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(!test.recordPresent)
    }

    @Test("a withdrawal whose leftovers stay past the window is a safety stop")
    func withdrawalNotVerified() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF, window: .milliseconds(300))
        test.residue.respond = { _ in ["route: 192.0.2.53"] }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-withdraw") })
        let withdraw = try #require(await offPool { test.step("fixture-dns-withdraw") })
        #expect(withdraw["ok"] as? Bool == false)
        #expect((withdraw["safety"] as? String)?.contains("192.0.2.53") == true)
        #expect(!test.recordPresent)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a clean answer that arrives after the window does not verify the withdrawal")
    func lateCleanAnswer() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF, window: .milliseconds(200))
        test.residue.delay = .milliseconds(400)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-withdraw") })
        let withdraw = try #require(await offPool { test.step("fixture-dns-withdraw") })
        #expect(withdraw["ok"] as? Bool == false)
        #expect((withdraw["safety"] as? String)?.contains("after the window") == true)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
    }

    @Test("an abort during the checks withdraws, shows it gone, stops the fixture and releases the directory")
    func abortDuringChecks() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-withdraw") })
        #expect(test.recordPresent)
        let checksBefore = test.residue.count
        test.harness.send("abort")
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(!test.recordPresent && test.residue.count > checksBefore)
        #expect(test.launcher.started.allSatisfy(reaped))
        // Released: another store can take the fixture directory.
        let store = try FixtureDNSStore.acquire(rootPath: test.helperRoot, expectedOwner: getuid())
        store.release()
    }

    @Test("a leftover with a live owner is kept and activation fails")
    func sweepLeftover() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF)
        let leftover = try FixtureDNSStore.acquire(rootPath: test.helperRoot, expectedOwner: getuid())
        let owner = FixtureDNSActivation.Owner(runID: UUID(), pid: 1, startSeconds: 1, startMicroseconds: 0)
        try leftover.activate(entries: [FixtureDNSEntryInput(profileID: profileA, host: BrokerSession.fixtureHost, port: 18443, serverPin: pin("I"),
                                                             servers: ["192.0.2.53"], domains: ["a.fixture.test"],
                                                             unusedPartners: ["192.0.2.52"])],
                              owner: owner, window: .seconds(600), now: 1_800_000_000)
        leftover.release()
        let before = try Data(contentsOf: URL(fileURLWithPath: test.record))
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        let activate = try #require(await offPool { test.step("fixture-dns-activate") })
        #expect(activate["ok"] as? Bool == false)
        #expect((activate["detail"] as? String)?.hasPrefix("sweep") == true)
        _ = await offPool { test.harness.outcome() }
        #expect(try Data(contentsOf: URL(fileURLWithPath: test.record)) == before)
    }

    @Test("a fixture that ignores end of input and SIGTERM is killed and reaped")
    func stopNeedsKill() async throws {
        let test = try FixtureCase(script: "trap '' TERM\n" + readiness + "\nwhile :; do sleep 0.02; done") { runtime, _ in
            runtime.stopGrace = .milliseconds(300)
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-stop") })
        let stop = try #require(await offPool { test.step("fixture-stop") })
        // Reaped and confirmed, but not a clean stop.
        #expect(stop["ok"] as? Bool == false && stop["safety"] == nil)
        #expect(stop["waitStatus"] as? Int == Int(SIGKILL))
        let anomalies = stop["anomalies"] as? [String] ?? []
        #expect(anomalies.contains("sent SIGKILL") && anomalies.contains("no end-of-input stopped line"))
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a descendant holding the output open is killed before the fixture is reaped, and the stop is not clean")
    func descendantHoldsOutput() async throws {
        let test = try FixtureCase(script: readiness + "\nsleep 30 &\necho $! > \"$CUE.pid\"\n" + stoppedOnEOF)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-stop") })
        let stop = try #require(await offPool { test.step("fixture-stop") })
        #expect(stop["ok"] as? Bool == false && stop["safety"] == nil)
        #expect(stop["waitStatus"] as? Int == 0)
        let anomalies = stop["anomalies"] as? [String] ?? []
        #expect(anomalies == ["1 other process(es) in the fixture's group"])
        let text = try String(contentsOfFile: test.cue + ".pid", encoding: .utf8)
        let descendant = try #require(pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)))
        #expect([.gone, .zombie].contains(LaneRun.processState(descendant)))
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a failed reap leaves the stop unconfirmed: a safety stop")
    func unknownWaitOutcome() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, _ in runtime.reap = { _ in nil } }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-stop") })
        let stop = try #require(await offPool { test.step("fixture-stop") })
        #expect(stop["ok"] as? Bool == false)
        #expect((stop["safety"] as? String)?.contains("wait outcome is unknown") == true)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
    }

    @Test("a monitor that cannot register stops the fixture and fails the start")
    func monitorRegistrationFails() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, _ in
            runtime.beforeMonitorRegistration = { changes in changes[0].ident = UInt(Int32.max) }
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-start") })
        let start = try #require(await offPool { test.step("fixture-start") })
        #expect(start["ok"] as? Bool == false && start["safety"] == nil)
        #expect((start["detail"] as? String)?.contains("monitor registration") == true)
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.count == 1 && test.launcher.started.allSatisfy(reaped))
    }

    @Test("a fixture that exits during the sweep is seen before anything is written, and is a loss even if the stop comes first")
    func exitDuringSweep() async throws {
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\nexit 4") { runtime, box in
            // A slow monitor: the failed step ends the session, and its stop
            // starts, before the monitor reports the exit.
            runtime.beforeMonitorEvent = { Thread.sleep(forTimeInterval: 1) }
            runtime.afterSweep = {
                guard let test = box.value, let pid = test.launcher.started.first else { return }
                test.touchCue()
                var info = siginfo_t()
                while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) != 0 && errno == EINTR {}
            }
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        let activate = try #require(await offPool { test.step("fixture-dns-activate") })
        #expect(activate["ok"] as? Bool == false && activate["safety"] == nil)
        #expect((activate["detail"] as? String)?.contains("fixture lost before publishing") == true)
        #expect(!test.recordPresent)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a loss that reaches the session after an abort still makes it a safety stop")
    func lossAfterAbort() async throws {
        let aborted = ResultBox<Bool>()
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\nexit 5")
        let box = FixtureCase.Box(test)
        test.residue.respond = { _ in
            // The loop takes the abort first; only then does the fixture go.
            _ = aborted.wait(.seconds(10))
            guard let test = box.value, let pid = test.launcher.started.first else { return [] }
            test.touchCue()
            var info = siginfo_t()
            while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) != 0 && errno == EINTR {}
            Thread.sleep(forTimeInterval: 0.5)
            return []
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-withdraw") })
        test.harness.send("next fixture-dns-withdraw")
        #expect(await offPool { test.harness.output.wait { $0["event"] as? String == "step-started" && $0["step"] as? String == "fixture-dns-withdraw" } } != nil)
        test.harness.send("abort")
        try await Task.sleep(for: .milliseconds(300))
        aborted.set(true)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(test.harness.output.events("fixture-lost").count == 1)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a step that does not stop in time still gets the record withdrawn and the fixture stopped")
    func wedgedActivation() async throws {
        let entered = ResultBox<Bool>()
        let retired = ResultBox<Bool>()
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, _ in
            // Outlives the stop wait counted from the session's retirement.
            runtime.afterRetire = { retired.set(true) }
            runtime.afterActivationWrite = {
                entered.set(true)
                _ = retired.wait(.seconds(20))
                Thread.sleep(forTimeInterval: 1.5)
            }
        }
        test.harness.configuration.stopWait = .milliseconds(300)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        test.harness.send("next fixture-dns-activate")
        #expect(await offPool { entered.wait(.seconds(10)) } == true)
        test.harness.send("abort")
        let outcome = await offPool { test.harness.outcome() }
        guard case .safetyStop(_, _)? = outcome else { Issue.record("\(String(describing: outcome))"); return }
        let ended = test.harness.output.events("session-ended").first
        #expect((ended?["safety"] as? String)?.contains("did not stop") == true)
        #expect(!test.recordPresent)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("an activation still sweeping when the session ends writes nothing")
    func retiredBeforeWrite() async throws {
        let entered = ResultBox<Bool>()
        let retired = ResultBox<Bool>()
        let written = ResultBox<Bool>()
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, _ in
            // Holds the activation until the session has retired it.
            runtime.afterRetire = { retired.set(true) }
            runtime.afterSweep = {
                entered.set(true)
                _ = retired.wait(.seconds(20))
            }
            runtime.afterActivationWrite = { written.set(true) }
        }
        test.harness.configuration.stopWait = .milliseconds(300)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        test.harness.send("next fixture-dns-activate")
        #expect(await offPool { entered.wait(.seconds(10)) } == true)
        test.harness.send("abort")
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(written.wait(.zero) == nil)
        #expect(!test.recordPresent)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a fixture that exits while the record is synced is seen before the rename")
    func exitBeforeRename() async throws {
        let written = ResultBox<Bool>()
        let test = try FixtureCase(script: readiness + "\nwhile [ ! -e \"$CUE\" ]; do sleep 0.02; done\nexit 4") { runtime, box in
            runtime.beforeRename = {
                guard let test = box.value, let pid = test.launcher.started.first else { return }
                test.touchCue()
                var info = siginfo_t()
                while waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) != 0 && errno == EINTR {}
            }
            runtime.afterActivationWrite = { written.set(true) }
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        let activate = try #require(await offPool { test.step("fixture-dns-activate") })
        #expect(activate["ok"] as? Bool == false && activate["safety"] == nil)
        #expect((activate["detail"] as? String)?.contains("fixture lost before the rename") == true)
        #expect(written.wait(.zero) == nil && !test.recordPresent)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("an activation still syncing when the session ends does not rename")
    func retiredBeforeRename() async throws {
        let entered = ResultBox<Bool>()
        let retired = ResultBox<Bool>()
        let written = ResultBox<Bool>()
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, _ in
            // Holds the activation until the session has retired it.
            runtime.afterRetire = { retired.set(true) }
            runtime.beforeRename = {
                entered.set(true)
                _ = retired.wait(.seconds(20))
            }
            runtime.afterActivationWrite = { written.set(true) }
        }
        test.harness.configuration.stopWait = .milliseconds(300)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        test.harness.send("next fixture-dns-activate")
        #expect(await offPool { entered.wait(.seconds(10)) } == true)
        test.harness.send("abort")
        #expect(isEnded(await offPool { test.harness.outcome() }))
        #expect(written.wait(.zero) == nil && !test.recordPresent)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("the loop's own step deadline, on the session clock, stops the rename")
    func loopDeadlineBeforeRename() async throws {
        let written = ResultBox<Bool>()
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, box in
            runtime.beforeRename = {
                guard let harness = box.value?.harness else { return }
                harness.clock.advance(harness.configuration.deadlines.running(.fixture(.activateDNS)) + .seconds(1))
            }
            runtime.afterActivationWrite = { written.set(true) }
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-dns-activate") })
        // The result arrives as the loop sees its deadline pass: it is still
        // recorded, within the step's own time, not after the stop wait.
        let started = ContinuousClock.now
        let activate = try #require(await offPool { test.step("fixture-dns-activate") })
        #expect(started.duration(to: .now) < .seconds(10))
        #expect(activate["ok"] as? Bool == false)
        #expect((activate["detail"] as? String)?.contains("the step deadline passed before the rename") == true)
        #expect(written.wait(.zero) == nil && !test.recordPresent)
        _ = await offPool { test.harness.outcome() }
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a group that cannot be shown clear keeps the fixture unreaped and stops the session for safety")
    func groupNotCleared() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF) { runtime, _ in runtime.groupMembers = { _ in nil } }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-stop") })
        let stop = try #require(await offPool { test.step("fixture-stop") })
        #expect((stop["safety"] as? String)?.contains("process group was not cleared") == true)
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        // Still the session's unreaped child: the group anchor was kept.
        let pid = try #require(test.launcher.started.first)
        var status: Int32 = 0
        #expect(waitpid(pid, &status, WNOHANG) == pid)
    }

    @Test("output after the end-of-input stopped line makes the stop unclean")
    func outputAfterStopLine() async throws {
        let test = try FixtureCase(script: readiness + "\n" + stoppedOnEOF
            + "\nprintf '%s\\n' '{\"event\":\"tunnel-open\",\"slot\":\"A\"}'")
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-stop") })
        let stop = try #require(await offPool { test.step("fixture-stop") })
        #expect(stop["ok"] as? Bool == false && stop["safety"] == nil)
        #expect((stop["anomalies"] as? [String])?.contains("fixture output after the stopped line") == true)
        #expect(stop["fixtureEvents"] as? Int == 0)
    }

    @Test("SIGTERM goes to the fixture's whole process group")
    func groupSignal() async throws {
        // The shell defers its trap until its foreground child ends; only a
        // group signal ends that child.
        let test = try FixtureCase(script: "trap 'echo >/dev/null' TERM\n" + readiness + "\nsleep 30\nexit 0") { runtime, _ in
            runtime.stopGrace = .milliseconds(500)
        }
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-stop") })
        let stop = try #require(await offPool { test.step("fixture-stop") })
        let anomalies = stop["anomalies"] as? [String] ?? []
        #expect(anomalies.contains("sent SIGTERM") && !anomalies.contains("sent SIGKILL"))
        #expect(stop["waitStatus"] as? Int == 0)
        #expect(test.launcher.started.allSatisfy(reaped))
    }

    @Test("a start still waiting for readiness when the session ends has its fixture stopped")
    func wedgedReadiness() async throws {
        let test = try FixtureCase(script: "sleep 30") { runtime, _ in runtime.readinessLimit = .seconds(20) }
        test.harness.configuration.stopWait = .milliseconds(300)
        test.harness.start()
        #expect(await offPool { test.steps(before: "fixture-start") })
        test.harness.send("next fixture-start")
        #expect(await eventually { test.launcher.started.count == 1 })
        test.harness.send("abort")
        #expect(isSafetyStop(await offPool { test.harness.outcome() }))
        #expect(test.launcher.started.allSatisfy(reaped))
    }
}
