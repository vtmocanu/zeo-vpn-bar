import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// `engine.startOpenVPN` from the frame and its descriptor to the launch, with
// real sockets and doubles for everything that needs root.

private let version = PrivilegedIPCWireContract.openVPNProtocolVersion

/// Collects the answers to one request.
private final class Answers: @unchecked Sendable {
    private let lock = NSLock()
    private var given: [(Data?, NSError?)] = []

    var count: Int { lock.withLock { given.count } }
    func add(_ data: Data?, _ error: NSError?) { lock.withLock { given.append((data, error)) } }

    func body() throws -> ResponseBody {
        let first = try #require(lock.withLock { given.first })
        #expect(first.1 == nil)
        let frame = try WireEnvelopeCodec.decodeResponseFrame(try #require(first.0))
        #expect(frame.requestID == requestID)
        return frame.body
    }

    /// The one that the answer names.
    var operation: PrivilegedIPCOperation? {
        guard let data = lock.withLock({ given.first?.0 }) else { return nil }
        return try? WireEnvelopeCodec.decodeResponseFrame(data).operation
    }

    var code: PrivilegedIPCErrorCode? {
        guard case .failure(let error)? = try? body() else { return nil }
        return error.code
    }

    var number: [UInt8]? {
        guard case .success(let value)? = try? body() else { return nil }
        return try? ResultPayloadDecoders.decodeEngineStartOpenVPN(value).number
    }
}

private let requestID = RequestID(rawValue: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")!

/// The app's end, and the runner's end as the app sends it.
private final class Ends: @unchecked Sendable {
    let app: Int32
    let runner: FileHandle

    init(_ type: Int32 = SOCK_STREAM) throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, type, 0, &ends) == 0)
        app = ends[0]
        runner = FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)
    }

    deinit { Darwin.close(app) }

    /// Nobody holds the runner's end any more.
    var isOver: Bool {
        var byte: UInt8 = 0
        return recv(app, &byte, 1, MSG_DONTWAIT) == 0
    }
}

private func startFrame(
    _ lease: CreatedLease, _ attemptID: AttemptID, capability: [UInt8]? = nil, version: UInt16 = version,
    added: [IPPrefix] = [], gateway: IPAddressLiteral = fixtureGateway
) throws -> Data {
    let request = try EngineStartOpenVPNRequest(
        profileID: profileA, leaseID: lease.leaseID, capability: LeaseCapability(copying: capability ?? lease.capabilityBytes),
        attemptID: attemptID, server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .udp,
        gatewayAddress: gateway,
        trustDigest: #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32))),
        excludedRoutes: [], includedRoutes: added)
    return try WireEnvelopeCodec.encodeEngineStartOpenVPNRequest(requestID: requestID, protocolVersion: version, request: request)
        .withUnsafeBytes { Data($0) }
}

private func negotiate(_ router: HelperRequestRouter, _ version: UInt16 = version) throws {
    let request = NegotiateRequest(supportedProtocolVersions: try SupportedProtocolVersions([version]))
    let frame = WireEnvelopeCodec.encodeRequestFrame(
        requestID: requestID, protocolVersion: 0, operation: .negotiate, payload: PayloadEncoders.negotiateRequestPayload(request))
    guard case .success = try WireEnvelopeCodec.decodeResponseFrame(#require(router.handle(frame).0)).body else {
        Issue.record("negotiation failed")
        return
    }
}

/// Keeps back the two time limits of a start until the test lets them pass, so
/// that a busy Mac does not end a start. Everything else runs as usual.
private final class LimitScheduler: EngineScheduler, @unchecked Sendable {
    private let lock = NSLock()
    private var limits: [Duration: [@Sendable () -> Void]] = [:]

    func passLimits(_ limit: Duration = PendingOpenVPNStart.limit) {
        let due = lock.withLock { limits.removeValue(forKey: limit) ?? [] }
        for work in due { work() }
    }

    private var held: [@Sendable () -> Void]?

    /// Keeps back all new work until `letGo`.
    func hold() { lock.withLock { held = [] } }

    func letGo() {
        let work = lock.withLock {
            defer { held = nil }
            return held ?? []
        }
        for item in work { run(item) }
    }

    func run(_ work: @escaping @Sendable () -> Void) {
        let isHeld = lock.withLock {
            held?.append(work)
            return held != nil
        }
        if !isHeld { TestScheduler().run(work) }
    }

    func run(after delay: Duration, _ work: @escaping @Sendable () -> Void) {
        guard [PendingOpenVPNStart.limit, startLimit].contains(delay) else { return TestScheduler().run(after: delay, work) }
        lock.withLock { limits[delay, default: []].append(work) }
    }
}

private let startLimit = Duration.seconds(60)

private struct StartFixture {
    /// Stands still unless a test moves it.
    let clock = TestClock()
    let scheduler = LimitScheduler()
    let engines: EngineFixture
    let router: HelperRequestRouter
    let lease: CreatedLease
    /// Routes that the user adds to the profile.
    var added: [IPPrefix] = []
    var gateway = fixtureGateway
    var harness: EngineHarness { engines.harness }

    /// `check` runs before the real check of a descriptor, `checked` after it.
    init(
        before check: @escaping @Sendable () -> Void = {}, after checked: @escaping @Sendable () -> Void = {}, onNow: (@Sendable () -> Void)? = nil,
        configure: ((inout EngineEnvironment, TestClock) -> Void)? = nil
    ) throws {
        let scheduler = scheduler, clock = clock
        engines = try EngineFixture(clock: clock, configure: { environment in
            environment.scheduler = scheduler
            configure?(&environment, clock)
            guard let onNow else { return }
            environment.now = {
                defer { onNow() }
                return clock.now
            }
        })
        router = try Self.connection(engines, before: check, after: checked)
        lease = try engines.lease(profileA, 1)
    }

    /// One more connection to the same helper.
    static func connection(
        _ engines: EngineFixture, before check: @escaping @Sendable () -> Void = {}, after checked: @escaping @Sendable () -> Void = {}
    ) throws -> HelperRequestRouter {
        let router = HelperRequestRouter(
            healthProvider: FoundationHealthProvider(), coordinator: engines.coordinator, engineSupervisor: engines.supervisor,
            protocolVersions: [1, 2, version],
            checkChannel: { handle in
                check()
                defer { checked() }
                return RunnerChannelEnd(taking: handle)
            })
        try negotiate(router)
        return router
    }

    func start(_ ends: Ends, _ attemptID: AttemptID = attempt(1), capability: [UInt8]? = nil) throws -> Answers {
        let answers = Answers()
        router.handle(try startFrame(lease, attemptID, capability: capability, added: added, gateway: gateway), channel: ends.runner) { answers.add($0, $1) }
        return answers
    }

    func stop(_ attemptID: AttemptID = attempt(1), capability: [UInt8]? = nil) throws -> ResponseBody {
        let request = EngineStopRequest(
            profileID: profileA, leaseID: lease.leaseID, capability: try LeaseCapability(copying: capability ?? lease.capabilityBytes),
            attemptID: attemptID)
        let frame = try WireEnvelopeCodec.encodeEngineStopRequest(requestID: requestID, protocolVersion: version, request: request)
            .withUnsafeBytes { Data($0) }
        return try WireEnvelopeCodec.decodeResponseFrame(#require(router.handle(frame).0)).body
    }

    func status(_ attemptID: AttemptID = attempt(1)) -> EngineStatusResult? {
        lease.capabilityBytes.withUnsafeBytes {
            let answer = engines.supervisor.status(
                profileID: profileA, leaseID: lease.leaseID, attemptID: attemptID, capability: $0, routeSliceSession: true)
            guard case .success(let status) = answer else { return nil }
            return status
        }
    }

    /// The router still answers other requests.
    func answersHealth() throws -> Bool {
        let frame = WireEnvelopeCodec.encodeRequestFrame(
            requestID: requestID, protocolVersion: version, operation: .health, payload: PayloadEncoders.healthRequestPayload())
        guard case .success = try WireEnvelopeCodec.decodeResponseFrame(#require(router.handle(frame).0)).body else { return false }
        return true
    }
}

@Suite("Helper: an OpenVPN start and its descriptor")
struct OpenVPNStartTests {
    @Test
    func theRunnerOfItsKindGetsTheChannelAndTheHelperKeepsNone() async throws {
        let fixture = try StartFixture()
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { answers.count == 1 })
        #expect(answers.number?.count == 32)
        #expect(await eventually { fixture.harness.processes.launches.count == 1 })
        let launch = try #require(fixture.harness.processes.launches.first)
        #expect(launch.kind == .openVPN && launch.executablePath == fakeStagedOpenVPNRunner)
        #expect(launch.hasDescriptorsOfItsKind)
        // The double keeps no copy, as a real launch would: nobody has one now.
        #expect(await eventually { ends.isOver })
        #expect(answers.count == 1)
        _ = try fixture.stop()
        #expect(await eventually { fixture.status()?.engineState == .exited })
    }

    @Test
    func eachStartHasANumberOfItsOwn() async throws {
        let first = try StartFixture(), second = try StartFixture()
        let ends = [try Ends(), try Ends()]
        let one = try first.start(ends[0]), two = try second.start(ends[1])
        #expect(await eventually { one.count == 1 && two.count == 1 })
        withExtendedLifetime(ends) {}
        #expect(one.number != nil && one.number != two.number)
    }

    @Test
    func onlyOneConnectedStreamSocketOfThisMacIsTaken() throws {
        func handle(_ descriptor: Int32) -> FileHandle { FileHandle(fileDescriptor: descriptor, closeOnDealloc: true) }
        let good = try Ends()
        let taken = try #require(RunnerChannelEnd(taking: good.runner))
        #expect(!good.isOver)
        #expect(taken.withDescriptorForLaunch { fcntl($0, F_GETFD) & FD_CLOEXEC } == FD_CLOEXEC)
        taken.close()
        #expect(good.isOver)
        #expect(taken.withDescriptorForLaunch { $0 } == nil)

        #expect(try RunnerChannelEnd(taking: Ends(SOCK_DGRAM).runner) == nil)
        #expect(RunnerChannelEnd(taking: handle(open("/dev/null", O_RDWR | O_CLOEXEC))) == nil)
        var pipes: [Int32] = [-1, -1]
        try #require(pipe(&pipes) == 0)
        #expect(RunnerChannelEnd(taking: handle(pipes[0])) == nil && RunnerChannelEnd(taking: handle(pipes[1])) == nil)
        #expect(RunnerChannelEnd(taking: handle(socket(AF_UNIX, SOCK_STREAM, 0))) == nil)
        #expect(RunnerChannelEnd(taking: handle(socket(AF_INET, SOCK_STREAM, 0))) == nil)

        // One that listens.
        let path = "/tmp/zeo-\(UUID().uuidString.prefix(8))"
        let listening = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listening, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        defer { unlink(path) }
        try #require(bound == 0 && listen(listening, 1) == 0)
        #expect(RunnerChannelEnd(taking: handle(listening)) == nil)
    }

    @Test
    func aWrongDescriptorStartsNothing() async throws {
        let fixture = try StartFixture()
        let ends = try Ends(SOCK_DGRAM)
        let answers = try fixture.start(ends)
        #expect(await eventually { answers.count == 1 })
        #expect(answers.code == .invalidArgument)
        #expect(fixture.status() == nil)
        // The next start is taken.
        let good = try Ends()
        let next = try fixture.start(good)
        #expect(await eventually { next.count == 1 })
        #expect(next.number != nil)
        withExtendedLifetime(good) {}
    }

    @Test
    func anAppThatIsGoneStartsNothing() async throws {
        let fixture = try StartFixture()
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0)
        let runner = FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)
        // Before the start, whose check runs on a thread of its own.
        close(ends[0])
        let answers = Answers()
        fixture.router.handle(try startFrame(fixture.lease, attempt(1), gateway: fixture.gateway), channel: runner) { answers.add($0, $1) }
        #expect(await eventually { answers.count == 1 })
        #expect(answers.code == .invalidArgument)
    }

    @Test
    func aWrongCapabilityClosesTheChannel() async throws {
        let fixture = try StartFixture()
        let ends = try Ends()
        let answers = try fixture.start(ends, capability: [UInt8](repeating: 0x55, count: 32))
        #expect(await eventually { answers.count == 1 && ends.isOver })
        #expect(answers.code == .notFound)
        #expect(fixture.harness.processes.launches.isEmpty)
    }

    /// The check hangs for longer than the limit.
    @Test
    func aCheckThatHangsEndsAtTheTimeLimit() async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        #expect(answers.count == 0)
        // Nothing else waits for it, and a second start is refused.
        #expect(try fixture.answersHealth())
        let second = try fixture.start(Ends(), attempt(2))
        #expect(second.count == 1 && second.code == .conflict)
        #expect(answers.count == 0)
        fixture.scheduler.passLimits()
        #expect(await eventually { answers.count == 1 })
        #expect(answers.code == .internalFailure)
        // The start is over, but its worker is not.
        let third = try fixture.start(Ends(), attempt(3))
        #expect(third.count == 1 && third.code == .conflict)

        gate.release()
        #expect(await eventually { ends.isOver })
        // The worker is free again.
        let good = try Ends()
        #expect(await eventually {
            guard let next = try? fixture.start(good, attempt(4)) else { return false }
            // A refusal is given at once, an admitted start later.
            return next.count == 0 || next.code != .conflict
        })
        #expect(answers.count == 1)
        #expect(fixture.status() == nil)
    }

    @Test("a check that ends just before the limit is admitted, one that ends at it is not", arguments: [1_999, 2_000])
    func theLimit(milliseconds: Int) async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        fixture.clock.advance(by: .milliseconds(milliseconds))
        gate.release()
        #expect(await eventually { answers.count == 1 })
        if milliseconds < 2_000 {
            #expect(answers.number != nil)
            // The limit has nothing left to end.
            fixture.scheduler.passLimits()
            #expect(fixture.status()?.engineState != .exited)
        } else {
            #expect(answers.code == .internalFailure)
            #expect(fixture.status() == nil)
            #expect(await eventually { ends.isOver })
        }
    }

    /// The check ends in time, but the registration would come too late.
    @Test
    func theLimitCountsUntilTheRegistration() async throws {
        let gate = Gate(), clock = Locked<TestClock?>(nil)
        // Every look at the clock after the check moves it past the limit.
        let fixture = try StartFixture(before: { gate.wait() }, onNow: { if gate.hasOpened { clock.value?.advance(by: .seconds(2)) } })
        clock.set(fixture.clock)
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        gate.release()
        #expect(await eventually { answers.count == 1 && ends.isOver })
        #expect(answers.code == .internalFailure)
        #expect(fixture.status() == nil && fixture.harness.processes.launches.isEmpty)
    }

    @Test
    func aNewNegotiationEndsAPendingStart() async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        try negotiate(fixture.router, 2)
        #expect(await eventually { answers.count == 1 })
        #expect(answers.code == .conflict)
        gate.release()
        #expect(await eventually { ends.isOver })
        #expect(fixture.status() == nil && answers.count == 1)
    }

    @Test
    func oneCheckAtATimeInTheWholeHelper() async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let hanging = try Ends(), good = try Ends()
        let first = try fixture.start(hanging)
        #expect(await eventually { gate.hasWaiter })
        let other = try StartFixture.connection(fixture.engines)
        func start(_ attemptID: AttemptID) throws -> Answers {
            let answers = Answers()
            other.handle(try startFrame(fixture.lease, attemptID), channel: good.runner) { answers.add($0, $1) }
            return answers
        }
        let refused = try start(attempt(2))
        #expect(refused.count == 1 && refused.code == .conflict)
        // The first connection is gone, its check still hangs.
        fixture.router.connectionInvalidated()
        #expect(await eventually { first.count == 1 })
        #expect(try start(attempt(3)).code == .conflict)
        gate.release()
        #expect(await eventually { hanging.isOver })
        let taken = try start(attempt(4))
        #expect(await eventually { taken.count == 1 })
        #expect(taken.number != nil)
    }

    /// Between the end of a check and the answer to its start.
    @Test
    func thePlaceIsTakenUntilTheStartIsDecided() async throws {
        let gate = Gate(), isChecked = DispatchSemaphore(value: 0)
        let fixture = try StartFixture(before: { gate.wait() }, after: { isChecked.signal() })
        let ends = try Ends(), good = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        let other = try StartFixture.connection(fixture.engines)
        let early = Answers(), router = fixture.router, frame = try startFrame(fixture.lease, attempt(2))
        // On a thread of its own, because it waits.
        let wasChecked = await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                continuation.resume(returning: router.lock.withLock {
                    gate.release()
                    // The check is over, and its start can only be decided
                    // under this lock.
                    let wasChecked = isChecked.wait(timeout: .now() + 20) == .success
                    other.handle(frame, channel: good.runner) { early.add($0, $1) }
                    return wasChecked
                })
            }
        }
        #expect(wasChecked)
        #expect(early.count == 1 && early.code == .conflict)
        #expect(await eventually { answers.count == 1 })
        #expect(answers.number != nil)
        withExtendedLifetime(ends) {}
    }

    @Test
    func theRequestIsGoneOnceItsStartIsCancelled() async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        weak var request = fixture.router.lock.withLock { fixture.router.pendingOpenVPNStart?.request }
        #expect(request != nil)
        fixture.scheduler.hold()
        fixture.scheduler.passLimits()
        // The worker still hangs and the answer is still on its way. Neither
        // has a reference to it.
        #expect(request == nil && !ends.isOver && answers.count == 0)
        fixture.scheduler.letGo()
        #expect(await eventually { answers.count == 1 })
        gate.release()
        #expect(await eventually { ends.isOver })
    }

    @Test
    func aStopEndsAPendingStartButOnlyWithTheRightCapability() async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        for body in [try fixture.stop(capability: [UInt8](repeating: 0x55, count: 32)), try fixture.stop(attempt(2))] {
            #expect(errorCode(body) == .notFound)
        }
        #expect(answers.count == 0)
        guard case .success(let value) = try fixture.stop() else { Issue.record("stop refused"); return }
        #expect(try ResultPayloadDecoders.decodeEngineStop(value).engineState == .exited)
        #expect(await eventually { answers.count == 1 })
        #expect(answers.code == .conflict)
        gate.release()
        #expect(await eventually { ends.isOver })
        #expect(fixture.status() == nil && fixture.harness.processes.launches.isEmpty)
        #expect(answers.count == 1)
    }

    @Test
    func theEndOfTheConnectionEndsAPendingStart() async throws {
        let gate = Gate()
        let fixture = try StartFixture(before: { gate.wait() })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        #expect(await eventually { gate.hasWaiter })
        fixture.router.connectionInvalidated()
        #expect(await eventually { answers.count == 1 })
        #expect(answers.code == .internalFailure)
        gate.release()
        #expect(await eventually { ends.isOver })
        #expect(fixture.status() == nil && fixture.harness.processes.launches.isEmpty)
        let late = try fixture.start(Ends(), attempt(2))
        #expect(late.count == 1 && late.code == .internalFailure)
    }

    @Test
    func aFailedLaunchEndsTheChannel() async throws {
        let fixture = try StartFixture()
        fixture.harness.processes.launchFailure = true
        let ends = try Ends()
        let answers = try fixture.start(ends)
        // The answer leaves after the start is registered: the engine can have ended before it.
        #expect(await eventually { answers.count == 1 && ends.isOver && fixture.status()?.engineState == .exited })
        #expect(answers.number != nil)
        #expect(fixture.status()?.exitReason == .launchFailed)
    }

    @Test
    func theMethodWithADescriptorTakesNothingElse() throws {
        let fixture = try StartFixture()
        func answer(_ frame: Data) throws -> Answers {
            let answers = Answers()
            fixture.router.handle(frame, channel: try Ends().runner) { answers.add($0, $1) }
            #expect(answers.count == 1)
            return answers
        }
        let health = WireEnvelopeCodec.encodeRequestFrame(
            requestID: requestID, protocolVersion: version, operation: .health, payload: PayloadEncoders.healthRequestPayload())
        #expect(try answer(health).code == .invalidRequest)
        let ordinary = try WireEnvelopeCodec.encodeEngineStartRequest(
            requestID: requestID, protocolVersion: version, request: startRequest(fixture.lease, profile: profileA, attempt: attempt(1)))
            .withUnsafeBytes { Data($0) }
        #expect(try answer(ordinary).code == .invalidRequest)
        #expect(fixture.status() == nil)
        // On a session without OpenVPN it does not even know its own.
        let older = HelperRequestRouter(
            healthProvider: FoundationHealthProvider(), coordinator: nil, engineSupervisor: nil, protocolVersions: [1, 2])
        try negotiate(older, 2)
        let answers = Answers()
        older.handle(
            WireEnvelopeCodec.encodeRequestFrame(requestID: requestID, protocolVersion: 2, operation: .engineStartOpenVPN, payload: .object([:])),
            channel: try Ends().runner) { answers.add($0, $1) }
        #expect(answers.code == .unknownOperation)
    }
}

extension StartFixture {
    /// The runner of a start that was taken, once it has its start.
    func startedRunner(_ ends: Ends) async throws -> (FakeRunner, Answers) {
        let answers = try start(ends)
        let runner = try #require(await engines.launchedRunner())
        #expect(await eventually { answers.count == 1 && runner.receivedOpenVPNStart != nil })
        withExtendedLifetime(ends) {}
        return (runner, answers)
    }
}

@Suite("Helper: an OpenVPN attempt from its start to its end")
struct OpenVPNAttemptTests {
    @Test
    func theRunnerGetsTheServerAndTheNumberThatTheAppGot() async throws {
        let fixture = try StartFixture()
        let (runner, answers) = try await fixture.startedRunner(Ends())
        let start = try #require(runner.receivedOpenVPNStart)
        #expect(start.number == answers.number)
        #expect(try start.server == VPNEndpoint(host: "vpn.example.com", port: 1_194) && start.transport == .udp)
        #expect(start.gatewayAddress == fixtureGateway && start.leaseID == fixture.lease.leaseID && start.attemptID == attempt(1))
        #expect(start.trustDigest.rawValue.hasSuffix(String(repeating: "0a", count: 32)))
        #expect(runner.sentCommands == ["openVPNStart"] && runner.receivedCookie == nil)
    }

    @Test("an attempt that comes up before its limit stays, one that comes up at the limit ends", arguments: [59_999, 60_000])
    func theLimit(milliseconds: Int) async throws {
        let fixture = try StartFixture()
        let ends = try Ends()
        let (runner, _) = try await fixture.startedRunner(ends)
        runner.push(.tlsConnected)
        fixture.clock.advance(by: .milliseconds(milliseconds))
        runner.push(.up(try metadata()))
        if milliseconds < 60_000 {
            #expect(await eventually { fixture.status()?.engineState == .up })
            // Up, it has no limit any more.
            fixture.clock.advance(by: .seconds(60))
            fixture.scheduler.passLimits(startLimit)
            #expect(fixture.status()?.engineState == .up)
            #expect(!runner.sentCommands.contains("stop"))
        } else {
            #expect(await eventually { fixture.status()?.engineState == .exited })
            #expect(fixture.status()?.exitReason == .gatewayUnreachable)
            #expect(runner.sentCommands == ["openVPNStart", "stop"])
        }
    }

    /// The runner says nothing and does not obey.
    @Test
    func aSilentRunnerIsKilledAfterTheLimit() async throws {
        let fixture = try StartFixture()
        let (runner, _) = try await fixture.startedRunner(Ends())
        runner.obeysStop = false
        fixture.clock.advance(by: startLimit)
        fixture.scheduler.passLimits(startLimit)
        #expect([.stopping, .exited].contains(fixture.status()?.engineState))
        // A late "up" does not bring it back.
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.exitReason == .gatewayUnreachable)
        #expect(runner.exit == .signaled(SIGKILL))
    }

    @Test
    func nothingIsLaunchedAfterTheLimit() async throws {
        // The time goes by between the registration and the launch.
        let fixture = try StartFixture(configure: { environment, clock in
            environment.leaseClaimProbe = { clock.advance(by: startLimit) }
        })
        let ends = try Ends()
        let answers = try fixture.start(ends)
        // The answer leaves after the start is registered: the engine can have ended before it.
        #expect(await eventually { answers.count == 1 && ends.isOver && fixture.status()?.engineState == .exited })
        #expect(answers.number != nil)
        #expect(fixture.status()?.exitReason == .gatewayUnreachable)
        #expect(fixture.harness.processes.launches.isEmpty)
    }

    @Test
    func itIsNotAskedToReconnectAndMayNotSayThatItWas() async throws {
        let fixture = try StartFixture()
        let (runner, _) = try await fixture.startedRunner(Ends())
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.status()?.engineState == .up })
        let answer = fixture.lease.capabilityBytes.withUnsafeBytes {
            fixture.engines.supervisor.reconnect(
                profileID: profileA, leaseID: fixture.lease.leaseID, attemptID: attempt(1), capability: $0)
        }
        guard case .success(.notNow) = answer else { Issue.record("not refused"); return }
        #expect(runner.sentReconnects.isEmpty)
        runner.push(.requestedReconnect(deadline: 1))
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.exitReason == .engineCrashed)
    }

    enum Leftover: CaseIterable { case nothing, process, interface, record }

    /// Only this says that the user can be asked while nothing runs, so it is
    /// never true before the end or when something may be left.
    @Test(arguments: Leftover.allCases)
    func theEndSaysWhetherTheCleanupIsProven(leftover: Leftover) async throws {
        let fixture = try StartFixture()
        let (_, _) = try await fixture.startedRunner(Ends())
        #expect(fixture.status()?.cleanupComplete == false)
        let harness = fixture.harness
        switch leftover {
        case .nothing: break
        case .process:
            let uid = try #require(harness.processes.launches.last?.uid)
            harness.processes.stubbornSurvivors = true
            harness.processes.setSurvivors([7_001], for: uid)
        case .interface:
            // The helper's wait for it has a limit, and this clock stands still.
            let clock = fixture.clock
            harness.presence.answer { _ in
                clock.advance(by: .milliseconds(100))
                return .present
            }
        case .record: fixture.engines.sandbox.fileSystem.inject(.rename, times: 1)
        }
        _ = try fixture.stop()
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.cleanupComplete == (leftover == .nothing))
    }

    @Test func dnsThatIsLeftIsNoProvenCleanup() async throws {
        let fixture = try StartFixture()
        let (_, _) = try await fixture.startedRunner(Ends())
        let left = LeaseJournalSnapshot.Resolver(
            token: String(repeating: "a1", count: 16), digest: String(repeating: "0f", count: 32), phase: .published)
        #expect(fixture.engines.coordinator.updateDNSRecords(
            leaseID: fixture.lease.leaseID, attemptID: attempt(1), resolvers: [left], guards: nil))
        _ = try fixture.stop()
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.cleanupComplete == false)
    }

    /// The answer to a server's question: the same lease, another attempt.
    @Test func afterAProvenCleanupTheLeaseTakesTheNextAttempt() async throws {
        let fixture = try StartFixture()
        let (_, _) = try await fixture.startedRunner(Ends())
        _ = try fixture.stop()
        #expect(await eventually { fixture.status()?.cleanupComplete == true })
        let ends = try Ends()
        let answers = try fixture.start(ends, attempt(2))
        #expect(await eventually { answers.count == 1 && fixture.harness.processes.launches.count == 2 })
        #expect(answers.number != nil && fixture.status(attempt(2))?.engineState == .starting)
        // A late call for the first one reaches nothing.
        #expect(fixture.status() == nil)
        guard case .failure(let error) = try fixture.stop() else { Issue.record("a late stop was taken"); return }
        #expect(error.code == .notFound)
        #expect(fixture.status(attempt(2))?.engineState == .starting)
        withExtendedLifetime(ends) {}
    }

    /// The routes may take 10 seconds.
    @Test("the time runs out while the routes are applied: the first limit names the reason", arguments: [55, 45])
    func theLimitDuringTheRoutes(seconds: Int) async throws {
        let isOn = Locked(false)
        let fixture = try StartFixture(configure: { environment, clock in
            environment.routePublicationProbe = { if isOn.value { clock.advance(by: .seconds(15)) } }
        })
        let (runner, _) = try await fixture.startedRunner(Ends())
        fixture.clock.advance(by: .seconds(seconds))
        isOn.set(true)
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.exitReason == (seconds == 55 ? .gatewayUnreachable : .networkApplyFailed))
    }

    @Test
    func aRouteOfTheUsersOwnIsInstalled() async throws {
        var fixture = try StartFixture()
        fixture.added = [try #require(IPPrefix(rawValue: "198.51.100.0/24"))]
        let (runner, _) = try await fixture.startedRunner(Ends())
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.status()?.engineState == .up })
        let report = try #require(fixture.status()?.network)
        #expect(report.addedRoutes == fixture.added && report.installedRouteCount == 1 && report.failure == nil)
        // In the table, too, and on the tunnel.
        let route = RouteRequest(prefix: fixture.added[0], gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
        #expect(fixture.harness.routes.rows.contains(RouteTableDouble.row(for: route)))
    }

    /// The system has its own route to it, and no VPN route may cover it.
    @Test func aServerOnThisMacNeedsNoRouteOfTheHelper() async throws {
        let thisMac = try #require(IPAddressLiteral(rawValue: [127, 0, 0, 1].map(String.init).joined(separator: ".")))
        let its = try #require(IPPrefix(rawValue: thisMac.rawValue + "/32"))
        var fixture = try StartFixture()
        fixture.gateway = thisMac
        fixture.added = [try #require(IPPrefix(rawValue: "198.51.100.0/24"))]
        let routes = fixture.harness.routes
        routes.place(KernelRoute(
            prefix: its, gateway: .address(thisMac, scope: 0), interfaceIndex: 1, flags: UInt32(RTF_UP | RTF_HOST)))
        let (runner, _) = try await fixture.startedRunner(Ends())
        runner.push(.tlsConnected)
        runner.push(.up(try metadata(gateway: thisMac)))
        #expect(await eventually { fixture.status()?.engineState == .up })
        let report = try #require(fixture.status()?.network)
        #expect(report.installedRouteCount == 1 && report.protectionRouteCount == 0 && report.failure == nil)
        _ = try fixture.stop()
        #expect(await eventually { fixture.status()?.cleanupComplete == true })
        #expect(routes.rows.map(\.prefix).contains(its))
    }

    @Test("an attempt whose interface is gone or another one ends, also without a route of its own", arguments: [false, true])
    func theInterface(isReplaced: Bool) async throws {
        let fixture = try StartFixture(configure: { environment, _ in environment.routeCheckInterval = .milliseconds(50) })
        let (runner, _) = try await fixture.startedRunner(Ends())
        runner.push(.tlsConnected)
        runner.push(.up(try metadata()))
        #expect(await eventually { fixture.status()?.engineState == .up })
        let name = try #require(fixture.status()?.interfaceName).rawValue
        let presence = fixture.harness.presence
        if isReplaced {
            presence.useDistinctIndices()
        } else {
            presence.answer { _ in .absent }
            presence.unreadableIndex([name])
        }
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.exitReason == .networkApplyFailed && fixture.status()?.network?.failure == .routesLost)
    }
}

/// Serves each connection of an anonymous listener with the given router.
private final class ChannelListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    let listener = NSXPCListener.anonymous()
    private let router: HelperRequestRouter
    private let gate: OpenRequestGate?

    init(_ router: HelperRequestRouter, gate: OpenRequestGate? = nil) {
        self.router = router
        self.gate = gate
        super.init()
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        HelperConnectionBinding.bind(connection, router: router, takesChannels: true, gate: gate)
        return true
    }
}

@Suite("Helper: an OpenVPN start over a real connection")
struct OpenVPNStartConnectionTests {
    @Test(.timeLimit(.minutes(1)))
    func theDescriptorArrivesAndBothMethodsWork() async throws {
        let fixture = try StartFixture()
        let server = ChannelListener(fixture.router)
        defer { server.listener.invalidate() }
        let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
        client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCChannelService.self)
        client.resume()
        defer { client.invalidate() }
        let ends = try Ends(), started = Answers(), health = Answers()
        let proxy = try #require(client.remoteObjectProxyWithErrorHandler { started.add(nil, $0 as NSError) } as? PrivilegedIPCChannelService)
        proxy.perform(
            WireEnvelopeCodec.encodeRequestFrame(
                requestID: requestID, protocolVersion: version, operation: .health, payload: PayloadEncoders.healthRequestPayload())
        ) { health.add($0, $1) }
        proxy.perform(try startFrame(fixture.lease, attempt(1)), channel: ends.runner) { started.add($0, $1) }
        #expect(await eventually(timeout: .seconds(50)) { started.count == 1 && health.count == 1 })
        #expect(started.number?.count == 32)
        guard case .success(let value) = try health.body() else { Issue.record("no health"); return }
        #expect(health.operation == .health)
        _ = try ResultPayloadDecoders.decodeHealth(value)
        #expect(await eventually(timeout: .seconds(50)) { fixture.harness.processes.launches.count == 1 })
        // The app closes its own copy after the answer; the helper has none.
        try ends.runner.close()
        #expect(await eventually(timeout: .seconds(50)) { ends.isOver })
    }
    private func isFree(_ gate: OpenRequestGate) -> Bool {
        var isFree = false
        gate.endIfIdle(mayEnd: { isFree = true; return false }, end: {})
        return isFree
    }

    /// The reply goes out on a thread that is not the call's own.
    @Test("a start counts as an open request while its descriptor is checked, and until its answer has left", .timeLimit(.minutes(1)))
    func aCheckKeepsTheHelperFromEnding() async throws {
        let check = Gate(), requests = OpenRequestGate()
        let fixture = try StartFixture(before: { check.wait() })
        let server = ChannelListener(fixture.router, gate: requests)
        defer { server.listener.invalidate() }
        let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
        client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCChannelService.self)
        client.resume()
        defer { client.invalidate() }
        // A descriptor that is refused, so that no engine keeps the helper.
        let ends = try Ends(SOCK_DGRAM), started = Answers()
        let proxy = try #require(client.remoteObjectProxyWithErrorHandler { started.add(nil, $0 as NSError) } as? PrivilegedIPCChannelService)
        proxy.perform(try startFrame(fixture.lease, attempt(1)), channel: ends.runner) { started.add($0, $1) }
        let isChecked = await eventually(timeout: .seconds(50)) { check.hasWaiter }
        let (wasFree, wasIdle) = (isFree(requests), fixture.engines.supervisor.isIdle)
        check.release()
        #expect(isChecked && !wasFree && !wasIdle)
        #expect(await eventually(timeout: .seconds(50)) { started.count == 1 })
        #expect(started.code == .invalidArgument)
        #expect(await eventually(timeout: .seconds(50)) { isFree(requests) && fixture.engines.supervisor.isIdle })
    }

    /// The whole last question of the helper, as `HelperUpdateWatch` asks it.
    @Test("an app that goes away during the check: the helper ends only once the check is over", .timeLimit(.minutes(1)))
    func theAppGoesAwayDuringTheCheck() async throws {
        let check = Gate(), requests = OpenRequestGate()
        let fixture = try StartFixture(before: { check.wait() })
        let coordinator = fixture.engines.coordinator
        // The lease is the fixture's own; without this its owner would count.
        coordinator.connectionEnded(fixtureConnection)
        #expect(coordinator.hasNothingToLose(), "control")
        let server = ChannelListener(fixture.router, gate: requests)
        defer { server.listener.invalidate() }
        let client = NSXPCConnection(listenerEndpoint: server.listener.endpoint)
        client.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCChannelService.self)
        client.resume()
        let ends = try Ends(SOCK_DGRAM)
        let proxy = try #require(client.remoteObjectProxyWithErrorHandler { _ in } as? PrivilegedIPCChannelService)
        proxy.perform(try startFrame(fixture.lease, attempt(1)), channel: ends.runner) { _, _ in }
        let isChecked = await eventually(timeout: .seconds(50)) { check.hasWaiter }
        client.invalidate()
        // The router has replied and nobody waits: only the check is left.
        let isUnanswered = await eventually(timeout: .seconds(50)) { isFree(requests) }
        let endedEarly = requests.endIfIdle(mayEnd: { coordinator.hasNothingToLose() }, end: {})
        check.release()
        #expect(isChecked && isUnanswered && !endedEarly)
        #expect(await eventually(timeout: .seconds(50)) { requests.endIfIdle(mayEnd: { coordinator.hasNothingToLose() }, end: {}) })
    }

    /// The router refuses the start, but the check itself cannot be ended.
    @Test("a check that hangs after its app is gone still keeps the helper from ending")
    func aHangingCheckWithoutItsApp() async throws {
        let check = Gate()
        let fixture = try StartFixture(before: { check.wait() })
        let answers = try fixture.start(Ends(SOCK_DGRAM))
        #expect(await eventually { check.hasWaiter })
        fixture.router.connectionInvalidated()
        #expect(await eventually { answers.count == 1 })
        let wasIdle = fixture.engines.supervisor.isIdle
        check.release()
        #expect(!wasIdle)
        #expect(await eventually { fixture.engines.supervisor.isIdle })
    }
}

@Suite("Helper: another offer of all traffic without a reconnect")
struct OfferUpdateTests {
    private func offering(_ offer: AllTrafficOffer) throws -> EngineNetworkMetadata {
        try metadata().offering(ipv4: offer, ipv6: .none)
    }

    @Test
    func anOpenVPNOfferIsTakenWhileUpAndAnythingElseIsNot() async throws {
        let fixture = try StartFixture()
        let ends = try Ends()
        let (runner, _) = try await fixture.startedRunner(ends)
        runner.push(.tlsConnected)
        runner.push(.up(try offering(.none)))
        #expect(await eventually { fixture.status()?.engineState == .up })
        runner.push(.metadata(try offering(.explicit)))
        #expect(await eventually { fixture.status()?.metadata?.allTrafficIPv4 == .explicit })
        #expect(fixture.status()?.engineState == .up)
        runner.push(.metadata(try metadata(dns: ["198.51.100.54"])))
        #expect(await eventually { fixture.status()?.engineState == .exited })
        #expect(fixture.status()?.exitReason == .engineCrashed)
    }

    /// The metadata of these tests has an IPv4 address only.
    @Test
    func anOfferThatTheSettingsCannotHaveIsUnclear() throws {
        let changed = try metadata().offering(ipv4: .explicit, ipv6: .explicit)
        #expect(changed.allTrafficIPv4 == .explicit && changed.allTrafficIPv6 == .unclear)
    }

    @Test
    func aboveItsBudgetAnOfferIsUnclearAndReconnectsAreNotUsedUp() throws {
        let clock = TestClock()
        var stream = TunnelStreamState(now: { clock.now })
        _ = stream.accept(.tlsConnected)
        _ = stream.accept(.up(try offering(.none)))
        let offered = try offering(.explicit)
        for _ in 0..<EngineRunnerProtocolContract.offerUpdateBurst {
            #expect(stream.accept(.metadata(offered)) == .offered(offered))
        }
        #expect(stream.accept(.metadata(offered)) == .offered(offered.offering(ipv4: .unclear, ipv6: .unclear)))
        clock.advance(by: .seconds(1))
        #expect(stream.accept(.metadata(offered)) == .offered(offered))
        // In a reconnect it is the answer to the repair, as before.
        for _ in 0..<EngineRunnerProtocolContract.maximumReconnectCyclesPerWindow {
            #expect(stream.accept(.reconnecting) == .reconnecting)
            #expect(stream.accept(.metadata(offered)) == .reconnected(offered))
        }
    }

    @Test
    func onlyTheOffersMayDifferFromWhatTheGatewaySent() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let own = try #require(IPAddressLiteral(rawValue: "198.51.100.99"))
        let engine = SupervisedEngine(
            leaseID: lease.leaseID, profileID: profileA, attemptID: attempt(1), connection: EngineConnectionToken(),
            gatewayAddress: fixtureGateway, handoff: EngineStartHandoff(try startRequest(lease, profile: profileA, attempt: attempt(1))),
            ownDNSServers: [own], usesGatewayNames: false, usesGatewayRoutes: false)
        let sent = try offering(.none)
        engine.markUp(metadata: try #require(engine.used(sent)), sent: sent)
        #expect(engine.replaceOffers(with: try offering(.explicit)) == .replaced)
        #expect(engine.currentMetadata?.allTrafficIPv4 == .explicit && engine.currentMetadata?.dnsServers == [own])
        #expect(engine.replaceOffers(with: try metadata(dns: ["198.51.100.54"])) == .different)
        engine.markReconnecting()
        #expect(engine.replaceOffers(with: sent) == .replaced)
        _ = engine.requestStop(nil)
        #expect(engine.replaceOffers(with: try offering(.explicit)) == .notNow)
        #expect(engine.currentMetadata?.allTrafficIPv4 == AllTrafficOffer.none)
    }
}
